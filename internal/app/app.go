// Package app 承载 My-Blog 的 HTTP 控制器、认证、审计与扩展集成。
package app

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"myblog/internal/config"
	"myblog/internal/hook"
	"myblog/internal/schema"
	"myblog/internal/signature"
	"myblog/internal/store"
)

const (
	appVersion    = "2.0.0"
	sessionCookie = "cb_sid"
)

// App 是单进程应用根对象；数据库连接池与扩展注册表由所有请求共享。
type App struct {
	cfg      config.Config
	db       *store.DB
	loc      *time.Location
	sessions SessionStore

	builtinModules  map[string]builtinModule
	bus             *hook.Bus
	qqHTTP          *http.Client
	lastMaintenance atomic.Int64
	installDone     atomic.Bool
	signatures      *signature.TrustStore
	extMu           sync.RWMutex
	extRuntimes     map[string]func()
}

// New 连接数据库、幂等建表并加载初始配置；仅由 CLI 入口调用。
func New(ctx context.Context, cfg config.Config) (*App, error) {
	if cfg.Prefix == "" {
		cfg.Prefix = "cb_"
	}
	db, err := store.Open(ctx, cfg.DSN, cfg.Prefix)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, db: db, loc: time.Local}
	trust, err := signature.LoadTrustStore(cfg.TrustedKeyDir)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	a.signatures = trust
	if err := schema.Ensure(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := a.seedDefaults(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	tz, err := a.GetOption(ctx, "timezone", "Asia/Shanghai")
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		loc, err = time.LoadLocation("Asia/Shanghai")
		if err != nil {
			loc = time.FixedZone("CST", 8*3600)
		}
	}
	// 站点时区仅属于当前 App；修改 time.Local 会与并发 HTTP、数据库时间读取产生数据竞争。
	a.loc = loc
	if cfg.SessionStore == "memory" {
		a.sessions = newMemorySessionStore()
	} else {
		a.sessions = &mysqlSessionStore{db: db, now: a.now}
	}
	if err := a.initRuntime(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	done, err := a.installed(ctx)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	a.installDone.Store(done)
	return a, nil
}

// Close 释放数据库连接与扩展运行时。
func (a *App) Close() error {
	return a.db.Close()
}

// DB 暴露受控存储层给同模块维护命令。
func (a *App) DB() *store.DB { return a.db }

// Config 返回当前只读配置。
func (a *App) Config() config.Config { return a.cfg }

// RunMaintenance 每日至多一次执行日志留存清理与过期临时数据回收。
func (a *App) RunMaintenance(ctx context.Context) {
	now := time.Now().Unix()
	last := a.lastMaintenance.Load()
	if last > 0 && now-last < 3600 {
		return
	}
	if !a.lastMaintenance.CompareAndSwap(last, now) {
		return
	}
	opts, err := a.loadOptions(ctx)
	if err != nil {
		log.Printf("[myblog] maintenance options failed: %v", err)
		a.lastMaintenance.Store(0)
		return
	}
	lastPurge, _ := parseIntStrict(opts["log_last_purge"])
	if now-int64(lastPurge) >= 86400 {
		retention, _ := parseIntStrict(opts["log_retention_days"])
		retention = effectiveLogRetention(retention)
		cutoff := a.now().Add(-time.Duration(retention) * 24 * time.Hour)
		if _, err := a.db.PurgeLogsBefore(ctx, cutoff); err != nil {
			log.Printf("[myblog] audit retention purge failed: %v", err)
		} else if err := a.SetOption(ctx, "log_last_purge", fmt.Sprint(now)); err != nil {
			log.Printf("[myblog] audit retention marker failed: %v", err)
		}
	}
	// 临时数据（含会话与限流计数器）只在 expires_at 到期后回收。
	if _, err := a.db.Query("plugin_data").Where("expires_at", "<", a.now()).Delete(ctx); err != nil {
		log.Printf("[myblog] expired plugin data purge failed: %v", err)
	}
}

// initRuntime 预留给主题、渲染器、扩展初始化；核心认证不依赖可选扩展。
func (a *App) initRuntime(ctx context.Context) error {
	return a.initExtensions(ctx)
}

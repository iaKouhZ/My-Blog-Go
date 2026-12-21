// My-Blog Go 单一入口：HTTP 服务、首次管理员初始化与结构升级命令。
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"myblog/internal/app"
	"myblog/internal/config"
	"myblog/internal/schema"
)

func main() {
	var (
		addrOverride = flag.String("addr", "", "监听地址（覆盖 MYBLOG_ADDR）")
		envFile      = flag.String("env-file", ".env", "可选 .env 配置路径；默认工作目录 .env（缺失时忽略），传空字符串禁用；系统环境变量优先")
		initAdmin    = flag.Bool("init-admin", false, "创建首位管理员并写入安装锁文件")
		username     = flag.String("username", "admin", "初始化管理员用户名")
		nickname     = flag.String("nickname", "", "初始化管理员昵称")
		email        = flag.String("email", "", "初始化管理员邮箱")
		upgrade      = flag.Bool("upgrade-schema", false, "幂等升级存量数据库结构到 schema_version=2")
		version      = flag.Bool("version", false, "输出构建版本")
	)
	flag.Parse()
	if *version {
		fmt.Println("myblog 2.0.0")
		return
	}
	cfg, err := config.LoadWithDotEnv(*envFile, *envFile == ".env")
	if err != nil {
		log.Fatalf("[myblog] 配置错误：%v", err)
	}
	if strings.TrimSpace(*addrOverride) != "" {
		cfg.Addr = strings.TrimSpace(*addrOverride)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	application, err := app.New(ctx, cfg)
	if err != nil {
		log.Fatalf("[myblog] 启动失败：%v", err)
	}
	defer func() {
		if err := application.Close(); err != nil {
			log.Printf("[myblog] 关闭数据库失败：%v", err)
		}
	}()
	if *upgrade {
		if err := schema.Upgrade(ctx, application.DB(), func(ctx context.Context, key, value string) error {
			return application.SetOption(ctx, key, value)
		}); err != nil {
			log.Fatalf("[myblog] 结构升级失败：%v", err)
		}
		if err := application.SetOption(ctx, "schema_version", "2"); err != nil {
			log.Fatalf("[myblog] 写入结构版本失败：%v", err)
		}
		application.AuditSystem(ctx, "admin", "schema.upgrade", "success", map[string]any{"schema_version": "2"})
		fmt.Println("schema upgrade complete: schema_version=2")
		return
	}
	if *initAdmin {
		password := os.Getenv("MYBLOG_INIT_PASSWORD")
		if password == "" {
			fmt.Fprint(os.Stderr, "管理员密码（可用 MYBLOG_INIT_PASSWORD 注入）：")
			raw, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
			if readErr != nil && strings.TrimSpace(raw) == "" {
				log.Fatalf("[myblog] 读取初始密码失败：%v", readErr)
			}
			password = strings.TrimRight(raw, "\r\n")
		}
		if _, err := application.InitAdmin(ctx, *username, password, *nickname, *email); err != nil {
			log.Fatalf("[myblog] 初始化失败：%v", err)
		}
		fmt.Println("管理员初始化完成：", *username)
		return
	}
	server := &http.Server{
		Addr:              cfg.Addr,
		Handler:           application,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("[myblog] HTTP 服务优雅关闭失败：%v", err)
		}
	}()
	log.Printf("[myblog] 2.0.0 listening on http://%s (env=%s)", cfg.Addr, cfg.Env)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[myblog] HTTP 服务异常退出：%v", err)
	}
}

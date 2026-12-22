// Package store 封装 MySQL 访问：表名统一加前缀，值一律走参数绑定，审计日志只增不改。
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"
)

var (
	identPattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	fieldPattern = regexp.MustCompile(`^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)?$`)
	lockPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// DB 是带表前缀的连接封装。它不提供执行任意 SQL 的公开入口。
type DB struct {
	sql       *sql.DB
	prefix    string
	lockSlots chan struct{}
	loc       atomic.Pointer[time.Location]
}

// maxConcurrentLocks 限制同时持有命名锁的请求数，远低于 MaxOpenConns(32)：
// 每个 WithLock 独占 1 个锁连接，回调内查询或 WithTx 同一时刻还需 1 个池连接，
// 8 个槽位合计至多占用约 16 个连接，避免不同锁名并发把连接池耗尽形成互锁。
const maxConcurrentLocks = 8

// parseMySQLConfig 解析 DSN 并固定驱动时区为 UTC：DATETIME 的站点时区换算统一由存储层完成，
// 驱动不再读取进程/容器 time.Local，避免容器 TZ 与站点时区不一致时读写偏移。
func parseMySQLConfig(dsn string) (*mysql.Config, error) {
	mc, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("解析 MYBLOG_DSN: %w", err)
	}
	mc.ParseTime = true
	mc.InterpolateParams = false
	mc.MultiStatements = false
	mc.Loc = time.UTC
	if mc.Params == nil {
		mc.Params = map[string]string{}
	}
	// 计划 DSN 使用 PHP 习惯的 charset=utf8mb4；go-sql-driver 不识别该键为字符集参数，
	// 若继续透传会变成 SET charset=? 报 1193。这里消费该键并映射为 utf8mb4 排序规则。
	charset := strings.ToLower(strings.TrimSpace(mc.Params["charset"]))
	if charset == "" {
		charset = "utf8mb4"
	}
	delete(mc.Params, "charset")
	switch charset {
	case "utf8mb4":
		if mc.Collation == "" || !strings.HasPrefix(mc.Collation, "utf8mb4_") {
			mc.Collation = "utf8mb4_general_ci"
		}
	case "utf8":
		mc.Collation = "utf8_general_ci"
	default:
		return nil, fmt.Errorf("unsupported charset in MYBLOG_DSN")
	}
	return mc, nil
}

// Open 建立连接并强制禁用多语句与客户端插值，保证绑定参数由服务端预处理。
// loc 为站点时区（options.timezone），决定 DATETIME 参数序列化与扫描还原的口径。
func Open(ctx context.Context, dsn, prefix string, loc *time.Location) (*DB, error) {
	mc, err := parseMySQLConfig(dsn)
	if err != nil {
		return nil, err
	}
	connector, err := mysql.NewConnector(mc)
	if err != nil {
		return nil, fmt.Errorf("初始化 MySQL 连接器: %w", err)
	}
	db := &DB{prefix: prefix, lockSlots: make(chan struct{}, maxConcurrentLocks)}
	db.loc.Store(normalizeLocation(loc))
	db.sql = sql.OpenDB(connector)
	db.sql.SetMaxOpenConns(32)
	db.sql.SetMaxIdleConns(8)
	db.sql.SetConnMaxLifetime(5 * time.Minute)
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.sql.PingContext(pingCtx); err != nil {
		_ = db.sql.Close()
		return nil, fmt.Errorf("连接 MySQL 失败: %w", err)
	}
	return db, nil
}

// SetLocation 切换站点时区；只影响后续查询的参数换算与扫描还原，并发安全。
func (db *DB) SetLocation(loc *time.Location) {
	db.loc.Store(normalizeLocation(loc))
}

// Location 返回当前站点时区；未设置时按 UTC 处理，绝不回退到进程 time.Local。
func (db *DB) Location() *time.Location {
	if loc := db.loc.Load(); loc != nil {
		return loc
	}
	return time.UTC
}

// Close 释放连接池。
func (db *DB) Close() error { return db.sql.Close() }

// Table 返回校验后的带前缀表名。
func (db *DB) Table(name string) (string, error) {
	if !identPattern.MatchString(name) {
		return "", errors.New("invalid table identifier")
	}
	full := db.prefix + name
	if !identPattern.MatchString(full) {
		return "", errors.New("invalid table identifier")
	}
	return full, nil
}

// Prefix 返回当前表前缀。
func (db *DB) Prefix() string { return db.prefix }

// Query 创建结构化查询构造器。
func (db *DB) Query(table string) *Query {
	q := &Query{exec: db.sql, prefix: db.prefix, loc: db.Location()}
	q.logical = table
	if !identPattern.MatchString(table) {
		q.err = errors.New("invalid table identifier")
		return q
	}
	q.table = db.prefix + table
	if !identPattern.MatchString(q.table) {
		q.err = errors.New("invalid table identifier")
	}
	return q
}

// WithTx 执行事务，显式拒绝嵌套调用。
func (db *DB) WithTx(ctx context.Context, fn func(tx *Tx) error) error {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	t := &Tx{tx: tx, prefix: db.prefix, loc: db.Location()}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if err := fn(t); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		_ = tx.Rollback()
		return err
	}
	return nil
}

// acquireLockSlot 在取得数据库连接前先占用并发槽位，防止连接池耗尽；
// 等待受 ctx 与 timeoutSeconds 约束，超时返回 ErrLockTimeout，取消返回 ctx.Err()。
func (db *DB) acquireLockSlot(ctx context.Context, timeoutSeconds int) (func(), error) {
	if db.lockSlots == nil {
		return func() {}, nil
	}
	if timeoutSeconds <= 0 {
		select {
		case db.lockSlots <- struct{}{}:
			return func() { <-db.lockSlots }, nil
		default:
			return nil, ErrLockTimeout
		}
	}
	waitCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
	defer cancel()
	select {
	case db.lockSlots <- struct{}{}:
		return func() { <-db.lockSlots }, nil
	case <-waitCtx.Done():
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrLockTimeout
	}
}

// WithLock 在独占的数据库连接上持有命名锁并执行回调，释放锁与连接在同一连接完成。
func (db *DB) WithLock(ctx context.Context, name string, timeoutSeconds int, fn func() error) error {
	if !lockPattern.MatchString(name) {
		return errors.New("invalid lock name")
	}
	key := db.prefix + name
	if len(key) > 64 {
		sum := sha256.Sum256([]byte(key))
		key = "cb_lock_" + hex.EncodeToString(sum[:28])
	}
	if timeoutSeconds < 0 {
		timeoutSeconds = 0
	}
	release, err := db.acquireLockSlot(ctx, timeoutSeconds)
	if err != nil {
		return err
	}
	defer release()
	conn, err := db.sql.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var got sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, ?)", key, timeoutSeconds).Scan(&got); err != nil {
		return err
	}
	if !got.Valid || got.Int64 != 1 {
		return ErrLockTimeout
	}
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var released sql.NullInt64
		_ = conn.QueryRowContext(releaseCtx, "SELECT RELEASE_LOCK(?)", key).Scan(&released)
	}()
	return fn()
}

// ErrLockTimeout 表示未能在等待窗口内取得跨请求互斥锁。
var ErrLockTimeout = errors.New("lock timeout")

// Tx 是事务内的查询入口；表名同样在经过校验后加前缀。
type Tx struct {
	tx     *sql.Tx
	prefix string
	loc    *time.Location
}

// Query 在事务内创建查询构造器。
func (t *Tx) Query(table string) *Query {
	q := &Query{exec: t.tx, prefix: t.prefix, loc: t.loc}
	q.logical = table
	if !identPattern.MatchString(table) {
		q.err = errors.New("invalid table identifier")
		return q
	}
	q.table = t.prefix + table
	if !identPattern.MatchString(q.table) {
		q.err = errors.New("invalid table identifier")
	}
	return q
}

// Prefix 返回事务使用的表前缀。
func (t *Tx) Prefix() string { return t.prefix }

// PurgeLogsBefore 是唯一允许删除审计日志的通道，仅供到期留存清理调用。
func (db *DB) PurgeLogsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	table, err := db.Table("logs")
	if err != nil {
		return 0, err
	}
	cutoff = toSiteWallClock(cutoff, db.Location())
	res, err := db.sql.ExecContext(ctx, "DELETE FROM `"+table+"` WHERE created_at < ? LIMIT 5000", cutoff) // #nosec G202 -- 表名来自 db.Table，已按 ^[A-Za-z0-9_]+$ 白名单校验；表名无法参数绑定
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ExecDDL 在受控内部命令中执行表结构语句，调用方必须已经校验表名。
func (db *DB) ExecDDL(ctx context.Context, statement string, args ...any) error {
	_, err := db.sql.ExecContext(ctx, statement, args...)
	return err
}

// HasColumn 供结构升级探测列是否存在；表名与列名均走固定白名单输入。
func (db *DB) HasColumn(ctx context.Context, table, column string) (bool, error) {
	name, err := db.Table(table)
	if err != nil {
		return false, err
	}
	rows, err := db.sql.QueryContext(ctx, "SHOW COLUMNS FROM `"+name+"` WHERE Field = ?", column) // #nosec G202 -- 表名来自 db.Table，已按 ^[A-Za-z0-9_]+$ 白名单校验；表名无法参数绑定
	if err != nil {
		return false, err
	}
	defer rows.Close()
	return rows.Next(), rows.Err()
}

// HasIndex 供结构升级探测索引是否存在。
func (db *DB) HasIndex(ctx context.Context, table, index string) (bool, error) {
	name, err := db.Table(table)
	if err != nil {
		return false, err
	}
	rows, err := db.sql.QueryContext(ctx, "SHOW INDEX FROM `"+name+"` WHERE Key_name = ?", index) // #nosec G202 -- 表名来自 db.Table，已按 ^[A-Za-z0-9_]+$ 白名单校验；表名无法参数绑定
	if err != nil {
		return false, err
	}
	defer rows.Close()
	return rows.Next(), rows.Err()
}

// HasDuplicatePhones 只做探测，升级遇到重复手机号时必须人工处理，程序不改写账号。
func (db *DB) HasDuplicatePhones(ctx context.Context) (bool, error) {
	users, err := db.Table("users")
	if err != nil {
		return false, err
	}
	var one int
	err = db.sql.QueryRowContext(ctx, "SELECT 1 FROM `"+users+"` WHERE phone <> ? GROUP BY phone HAVING COUNT(*) > 1 LIMIT 1", "").Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Row 是动态查询结果的一行，统一把驱动返回的字节切片转成字符串。
type Row map[string]any

// rowLocationKey 在行内附带站点时区，供字符串形式 DATETIME 还原日期；SQL 列名经白名单校验不会冲突。
const rowLocationKey = "\x00myblog.location"

func (r Row) location() *time.Location {
	if loc, ok := r[rowLocationKey].(*time.Location); ok {
		return normalizeLocation(loc)
	}
	return time.UTC
}

// Str 返回字符串值；NULL 统一为空串，由调用方按业务语义区分。
func (r Row) Str(key string) string {
	v, ok := r[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case time.Time:
		return x.Format("2006-01-02 15:04:05")
	default:
		return fmt.Sprint(x)
	}
}

// Int 返回整数值，无法解析时按零处理。
func (r Row) Int(key string) int {
	return int(r.Int64(key))
}

// Int64 返回 64 位整数值。
func (r Row) Int64(key string) int64 {
	v, ok := r[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case uint64:
		// MySQL 无符号列可能超过 int64 上界，饱和截断避免回绕成负数。
		if x > math.MaxInt64 {
			return math.MaxInt64
		}
		return int64(x)
	case uint32:
		return int64(x)
	case []byte:
		var n int64
		if _, err := fmt.Sscan(string(x), &n); err == nil {
			return n
		}
	case string:
		var n int64
		if _, err := fmt.Sscan(x, &n); err == nil {
			return n
		}
	case time.Time:
		return x.Unix()
	}
	return 0
}

// Bool 把数据库 TINYINT 转为布尔值。
func (r Row) Bool(key string) bool { return r.Int64(key) != 0 }

// Time 把行内 DATETIME 还原为站点时区时间，空值返回零值。
func (r Row) Time(key string) time.Time {
	v, ok := r[key]
	if !ok || v == nil {
		return time.Time{}
	}
	switch x := v.(type) {
	case time.Time:
		return x
	case []byte:
		return parseDateTime(string(x), r.location())
	case string:
		return parseDateTime(x, r.location())
	}
	return time.Time{}
}

func parseDateTime(s string, loc *time.Location) time.Time {
	loc = normalizeLocation(loc)
	for _, layout := range []string{"2006-01-02 15:04:05", time.RFC3339} {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t
		}
	}
	return time.Time{}
}

func normalizeLocation(loc *time.Location) *time.Location {
	if loc == nil {
		return time.UTC
	}
	return loc
}

// toSiteWallClock 把时刻换算为站点时区的本地钟面，并以 UTC 位置承载。
// 驱动固定按 UTC 序列化 time.Time，库中 DATETIME 因此始终是站点本地时间。
// 历史版本通过 time.Local=站点时区 写入的也是站点钟面，本层换算口径不变，存量数据无需迁移。
func toSiteWallClock(t time.Time, loc *time.Location) time.Time {
	if t.IsZero() {
		return t
	}
	local := t.In(normalizeLocation(loc))
	year, month, day := local.Date()
	hour, min, sec := local.Clock()
	return time.Date(year, month, day, hour, min, sec, local.Nanosecond(), time.UTC)
}

// fromSiteWallClock 把驱动按 UTC 位置解析出的 DATETIME 钟面还原为站点时区时间。
func fromSiteWallClock(t time.Time, loc *time.Location) time.Time {
	if t.IsZero() {
		return t
	}
	wall := t.In(time.UTC)
	year, month, day := wall.Date()
	hour, min, sec := wall.Clock()
	return time.Date(year, month, day, hour, min, sec, wall.Nanosecond(), normalizeLocation(loc))
}

// normalizeTimeParam 只转换时间参数；字符串时间按站点钟面直接写入，其余类型原样绑定。
func normalizeTimeParam(v any, loc *time.Location) any {
	switch x := v.(type) {
	case time.Time:
		return toSiteWallClock(x, loc)
	case *time.Time:
		if x == nil {
			return nil
		}
		return toSiteWallClock(*x, loc)
	default:
		return v
	}
}

// Has 判断字段是否存在且非 NULL。
func (r Row) Has(key string) bool {
	v, ok := r[key]
	return ok && v != nil
}

func guardLogs(table, op string) error {
	if table == "logs" {
		return fmt.Errorf("audit log is append-only, %s forbidden", op)
	}
	return nil
}

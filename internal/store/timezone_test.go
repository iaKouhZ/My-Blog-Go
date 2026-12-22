package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

type fakeStoreState struct {
	mu      sync.Mutex
	execs   []fakeStoreCall
	queries []fakeStoreCall
	columns []string
	rows    [][]driver.Value
}

type fakeStoreCall struct {
	query string
	args  []any
}

func namedValues(args []driver.NamedValue) []any {
	out := make([]any, len(args))
	for i := range args {
		out[i] = args[i].Value
	}
	return out
}

func (s *fakeStoreState) recordExec(query string, args []driver.NamedValue) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.execs = append(s.execs, fakeStoreCall{query: query, args: namedValues(args)})
}

func (s *fakeStoreState) recordQuery(query string, args []driver.NamedValue) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, fakeStoreCall{query: query, args: namedValues(args)})
}

func (s *fakeStoreState) setRows(columns []string, rows ...[]driver.Value) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.columns = append([]string(nil), columns...)
	s.rows = append([][]driver.Value(nil), rows...)
}

func (s *fakeStoreState) snapshotRows() ([]string, [][]driver.Value) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.columns...), append([][]driver.Value(nil), s.rows...)
}

func (s *fakeStoreState) lastExec() fakeStoreCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.execs) == 0 {
		return fakeStoreCall{}
	}
	return s.execs[len(s.execs)-1]
}

func (s *fakeStoreState) lastQuery() fakeStoreCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queries) == 0 {
		return fakeStoreCall{}
	}
	return s.queries[len(s.queries)-1]
}

type fakeStoreConnector struct {
	state *fakeStoreState
}

func (c *fakeStoreConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeStoreConn{state: c.state}, nil
}

func (c *fakeStoreConnector) Driver() driver.Driver { return fakeStoreDriver{} }

type fakeStoreDriver struct{}

func (fakeStoreDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("fake driver requires connector")
}

type fakeStoreConn struct {
	state *fakeStoreState
}

func (c *fakeStoreConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare unsupported")
}

func (c *fakeStoreConn) Close() error { return nil }

func (c *fakeStoreConn) Begin() (driver.Tx, error) {
	return &fakeStoreTx{state: c.state}, nil
}

func (c *fakeStoreConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &fakeStoreTx{state: c.state}, nil
}

func (c *fakeStoreConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.recordQuery(query, args)
	cols, rows := c.state.snapshotRows()
	return &fakeStoreRows{columns: cols, rows: rows}, nil
}

func (c *fakeStoreConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.recordExec(query, args)
	return fakeStoreResult(1), nil
}

type fakeStoreTx struct {
	state *fakeStoreState
}

func (t *fakeStoreTx) Commit() error   { return nil }
func (t *fakeStoreTx) Rollback() error { return nil }

func (t *fakeStoreTx) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	t.state.recordQuery(query, args)
	cols, rows := t.state.snapshotRows()
	return &fakeStoreRows{columns: cols, rows: rows}, nil
}

func (t *fakeStoreTx) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	t.state.recordExec(query, args)
	return fakeStoreResult(1), nil
}

type fakeStoreRows struct {
	columns []string
	rows    [][]driver.Value
	index   int
}

func (r *fakeStoreRows) Columns() []string { return r.columns }
func (r *fakeStoreRows) Close() error      { return nil }

func (r *fakeStoreRows) Next(dest []driver.Value) error {
	if r.index >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.index])
	r.index++
	return nil
}

type fakeStoreResult int64

func (r fakeStoreResult) LastInsertId() (int64, error) { return int64(r), nil }
func (r fakeStoreResult) RowsAffected() (int64, error) { return int64(r), nil }

func newFakeStoreDB(t *testing.T, loc *time.Location, state *fakeStoreState) *DB {
	t.Helper()
	db := &DB{prefix: "cb_", lockSlots: make(chan struct{}, maxConcurrentLocks)}
	db.loc.Store(normalizeLocation(loc))
	db.sql = sql.OpenDB(&fakeStoreConnector{state: state})
	t.Cleanup(func() { _ = db.sql.Close() })
	return db
}

func mustStoreLocation(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Skipf("时区数据不可用 %s: %v", name, err)
	}
	return loc
}

func timeArguments(args []any) []time.Time {
	out := make([]time.Time, 0, 1)
	for _, arg := range args {
		if tm, ok := arg.(time.Time); ok {
			out = append(out, tm)
		}
	}
	return out
}

func assertDriverWallClock(t *testing.T, got any, want string) {
	t.Helper()
	tm, ok := got.(time.Time)
	if !ok {
		t.Fatalf("参数类型为 %T，期望 time.Time", got)
	}
	if tm.Location() != time.UTC {
		t.Fatalf("时间参数位置为 %v，期望 UTC", tm.Location())
	}
	if wall := tm.Format("2006-01-02 15:04:05"); wall != want {
		t.Fatalf("驱动写入钟面为 %q，期望 %q", wall, want)
	}
}

func TestParseMySQLConfigPinsUTCLocation(t *testing.T) {
	mc, err := parseMySQLConfig("user:pass@tcp(127.0.0.1:3306)/blog?charset=utf8mb4&parseTime=false&loc=Asia%2FShanghai&multiStatements=true")
	if err != nil {
		t.Fatalf("parseMySQLConfig: %v", err)
	}
	if mc.Loc != time.UTC {
		t.Fatalf("driver Loc = %v，期望 UTC", mc.Loc)
	}
	if !mc.ParseTime || mc.InterpolateParams || mc.MultiStatements {
		t.Fatalf("驱动安全参数异常: parseTime=%v interpolateParams=%v multiStatements=%v", mc.ParseTime, mc.InterpolateParams, mc.MultiStatements)
	}
	if mc.Collation != "utf8mb4_general_ci" {
		t.Fatalf("collation = %q，期望 utf8mb4_general_ci", mc.Collation)
	}
	if _, exists := mc.Params["charset"]; exists {
		t.Fatal("charset 参数应从 DSN 参数中移除")
	}
	if _, err := parseMySQLConfig("user:pass@tcp(127.0.0.1:3306)/blog?unknown=%zz"); err == nil {
		t.Fatal("非法 DSN 应报错")
	}
}

func TestSiteWallClockRoundTripAcrossZones(t *testing.T) {
	locations := []*time.Location{
		mustStoreLocation(t, "Asia/Shanghai"),
		time.UTC,
		mustStoreLocation(t, "America/New_York"),
		time.FixedZone("CST", 8*3600),
		mustStoreLocation(t, "Asia/Kolkata"),
	}
	instants := []time.Time{
		time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC),
		time.Date(2026, 7, 1, 16, 30, 15, 123000000, time.UTC),
	}
	for _, loc := range locations {
		for _, instant := range instants {
			want := instant.In(loc).Format("2006-01-02 15:04:05")
			stored := toSiteWallClock(instant, loc)
			if stored.Location() != time.UTC {
				t.Fatalf("%s: 存储钟面位置 = %v，期望 UTC", loc, stored.Location())
			}
			if got := stored.Format("2006-01-02 15:04:05"); got != want {
				t.Fatalf("%s: 驱动 Loc=UTC 写入钟面 = %q，期望 %q", loc, got, want)
			}
			// 驱动按 Loc=UTC 解析出的钟面与 stored 相同；还原后必须仍是同一时刻且显示不变。
			read := fromSiteWallClock(stored, loc)
			if read.Location().String() != loc.String() {
				t.Fatalf("%s: 还原位置 = %s", loc, read.Location())
			}
			if got := read.Format("2006-01-02 15:04:05"); got != want {
				t.Fatalf("%s: 还原钟面 = %q，期望 %q", loc, got, want)
			}
			if !read.Equal(instant) {
				t.Fatalf("%s: 往返时刻 %s != %s", loc, read, instant)
			}
		}
	}
	shanghai := mustStoreLocation(t, "Asia/Shanghai")
	if !toSiteWallClock(time.Time{}, shanghai).IsZero() || !fromSiteWallClock(time.Time{}, shanghai).IsZero() {
		t.Fatal("零值时间必须保持零值")
	}
}

func TestQueryTimeParamsAndRowScanUseSiteZone(t *testing.T) {
	site := mustStoreLocation(t, "Asia/Shanghai")
	instant := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC) // 上海 12:00
	const wall = "2026-12-22 12:00:00"
	ctx := context.Background()

	t.Run("where and row scan", func(t *testing.T) {
		state := &fakeStoreState{}
		state.setRows([]string{"id", "created_at", "note"}, []driver.Value{
			int64(7), time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC), []byte("n"),
		})
		db := newFakeStoreDB(t, site, state)
		row, err := db.Query("logs").Where("created_at", ">=", instant).First(ctx)
		if err != nil || row == nil {
			t.Fatalf("First: row=%v err=%v", row, err)
		}
		args := timeArguments(state.lastQuery().args)
		if len(args) != 1 {
			t.Fatalf("查询时间参数数量 = %d，期望 1", len(args))
		}
		assertDriverWallClock(t, args[0], wall)
		got := row.Time("created_at")
		if got.Location().String() != site.String() || got.Format("2006-01-02 15:04:05") != wall {
			t.Fatalf("扫描还原 = %v (%q)", got, got.Format("2006-01-02 15:04:05"))
		}
		if !got.Equal(instant) {
			t.Fatalf("扫描时刻 %s != %s", got, instant)
		}
		if row.Str("created_at") != wall || row.Int64("id") != 7 || row.Str("note") != "n" {
			t.Fatalf("行字段异常: %v", row)
		}
	})

	t.Run("audit string datetime and date filters stay site clock", func(t *testing.T) {
		state := &fakeStoreState{}
		db := newFakeStoreDB(t, site, state)
		if _, err := db.Query("logs").Insert(ctx, map[string]any{"action": "x", "created_at": "2026-12-22 12:00:00"}); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		found := false
		for _, arg := range state.lastExec().args {
			if s, ok := arg.(string); ok && s == "2026-12-22 12:00:00" {
				found = true
			}
		}
		if !found {
			t.Fatalf("字符串 DATETIME 应按站点钟面原样绑定: %v", state.lastExec().args)
		}
		state.setRows([]string{"id"}, []driver.Value{int64(1)})
		q := db.Query("logs").Where("created_at", ">=", "2026-12-22 00:00:00").Where("created_at", "<=", "2026-12-22 23:59:59")
		if _, err := q.Select(ctx, "id"); err != nil {
			t.Fatalf("Select: %v", err)
		}
		qargs := state.lastQuery().args
		if len(qargs) != 2 || qargs[0] != "2026-12-22 00:00:00" || qargs[1] != "2026-12-22 23:59:59" {
			t.Fatalf("日期筛选字符串被意外转换: %v", qargs)
		}
		state.setRows([]string{"created_at"}, []driver.Value{time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)})
		row, err := db.Query("logs").First(ctx)
		if err != nil || row == nil {
			t.Fatalf("First: row=%v err=%v", row, err)
		}
		if got := row.Time("created_at"); got.Location().String() != site.String() || got.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
			t.Fatalf("存量站点钟面被重新偏移: %v", got)
		}
	})

	t.Run("where in", func(t *testing.T) {
		state := &fakeStoreState{}
		state.setRows([]string{"id"}, []driver.Value{int64(1)})
		db := newFakeStoreDB(t, site, state)
		if _, err := db.Query("posts").WhereIn("created_at", []any{instant, instant.Add(2 * time.Hour)}).Select(ctx, "id"); err != nil {
			t.Fatalf("Select: %v", err)
		}
		args := timeArguments(state.lastQuery().args)
		if len(args) != 2 {
			t.Fatalf("WhereIn 时间参数数量 = %d，期望 2", len(args))
		}
		assertDriverWallClock(t, args[0], wall)
		assertDriverWallClock(t, args[1], "2026-12-22 14:00:00")
	})

	t.Run("where any groups", func(t *testing.T) {
		state := &fakeStoreState{}
		state.setRows([]string{"id"}, []driver.Value{int64(1)})
		db := newFakeStoreDB(t, site, state)
		q := db.Query("comments").WhereAnyGroups([][]Cond{
			{{Field: "created_at", Op: "<", Value: instant}},
			{{Field: "created_at", Op: "=", Value: instant.Add(-time.Hour)}},
		})
		if _, err := q.Select(ctx, "id"); err != nil {
			t.Fatalf("Select: %v", err)
		}
		args := timeArguments(state.lastQuery().args)
		if len(args) != 2 {
			t.Fatalf("WhereAnyGroups 时间参数数量 = %d，期望 2", len(args))
		}
		assertDriverWallClock(t, args[0], wall)
		assertDriverWallClock(t, args[1], "2026-12-22 11:00:00")
	})

	t.Run("insert update upsert purge and tx", func(t *testing.T) {
		state := &fakeStoreState{}
		db := newFakeStoreDB(t, site, state)

		ptr := instant
		if _, err := db.Query("posts").Insert(ctx, map[string]any{
			"title": "t", "created_at": instant, "updated_at": &ptr,
		}); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		insArgs := timeArguments(state.lastExec().args)
		if len(insArgs) != 2 {
			t.Fatalf("Insert 时间参数数量 = %d，期望 2", len(insArgs))
		}
		for _, arg := range insArgs {
			assertDriverWallClock(t, arg, wall)
		}

		if _, err := db.Query("posts").Where("id", "=", int64(1)).Update(ctx, map[string]any{"updated_at": instant}); err != nil {
			t.Fatalf("Update: %v", err)
		}
		updArgs := timeArguments(state.lastExec().args)
		if len(updArgs) != 1 {
			t.Fatalf("Update 时间参数数量 = %d，期望 1", len(updArgs))
		}
		assertDriverWallClock(t, updArgs[0], wall)

		if _, err := db.Query("plugin_data").Upsert(ctx, map[string]any{"data_key": "k", "expires_at": instant}, []string{"expires_at"}); err != nil {
			t.Fatalf("Upsert: %v", err)
		}
		upsArgs := timeArguments(state.lastExec().args)
		if len(upsArgs) != 1 {
			t.Fatalf("Upsert 时间参数数量 = %d，期望 1", len(upsArgs))
		}
		assertDriverWallClock(t, upsArgs[0], wall)

		if _, err := db.PurgeLogsBefore(ctx, instant); err != nil {
			t.Fatalf("PurgeLogsBefore: %v", err)
		}
		purgeArgs := timeArguments(state.lastExec().args)
		if len(purgeArgs) != 1 {
			t.Fatalf("PurgeLogsBefore 时间参数数量 = %d，期望 1", len(purgeArgs))
		}
		assertDriverWallClock(t, purgeArgs[0], wall)

		if err := db.WithTx(ctx, func(tx *Tx) error {
			_, err := tx.Query("posts").Where("id", "=", int64(1)).Update(ctx, map[string]any{"updated_at": instant})
			return err
		}); err != nil {
			t.Fatalf("WithTx: %v", err)
		}
		txArgs := timeArguments(state.lastExec().args)
		if len(txArgs) != 1 {
			t.Fatalf("事务 Update 时间参数数量 = %d，期望 1", len(txArgs))
		}
		assertDriverWallClock(t, txArgs[0], wall)
	})
}

func TestRowTimeStringParsesInSiteLocation(t *testing.T) {
	site := mustStoreLocation(t, "Asia/Shanghai")
	row := Row{"created_at": "2026-12-22 12:00:00"}
	row[rowLocationKey] = site
	got := row.Time("created_at")
	if got.Location().String() != site.String() || got.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
		t.Fatalf("字符串 DATETIME 还原异常: %v", got)
	}
	rowBytes := Row{"created_at": []byte("2026-12-22 12:00:00")}
	rowBytes[rowLocationKey] = site
	gotBytes := rowBytes.Time("created_at")
	if !gotBytes.Equal(got) || gotBytes.Location().String() != site.String() {
		t.Fatalf("字节 DATETIME 还原异常: %v", gotBytes)
	}
	if !got.Equal(time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("站点钟面 12:00 不对应 04:00 UTC: %s", got)
	}
}

func TestDBSetLocationChangesTimeInterpretation(t *testing.T) {
	site := mustStoreLocation(t, "Asia/Shanghai")
	state := &fakeStoreState{}
	state.setRows([]string{"created_at"}, []driver.Value{time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)})
	db := newFakeStoreDB(t, site, state)
	ctx := context.Background()

	first, err := db.Query("logs").First(ctx)
	if err != nil || first == nil {
		t.Fatalf("First: row=%v err=%v", first, err)
	}
	if got := first.Time("created_at"); got.Location().String() != site.String() || got.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
		t.Fatalf("初始站点时区还原异常: %v", got)
	}

	db.SetLocation(time.UTC)
	if db.Location() != time.UTC {
		t.Fatalf("SetLocation 后 Location = %v", db.Location())
	}
	state.setRows([]string{"created_at"}, []driver.Value{time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)})
	second, err := db.Query("logs").First(ctx)
	if err != nil || second == nil {
		t.Fatalf("First: row=%v err=%v", second, err)
	}
	if got := second.Time("created_at"); got.Location() != time.UTC || got.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
		t.Fatalf("切换 UTC 后还原异常: %v", got)
	}

	db.SetLocation(nil)
	if db.Location() != time.UTC {
		t.Fatal("nil 位置应按 UTC 处理")
	}
}

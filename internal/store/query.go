package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type queryExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

var allowedOps = map[string]bool{
	"=": true, "!=": true, "<": true, ">": true, "<=": true, ">=": true,
	"LIKE": true, "NOT LIKE": true,
}

// Cond 是一条参数化条件；字段与运算符走白名单，值始终绑定。
type Cond struct {
	Field string
	Op    string
	Value any
}

// Query 是结构化查询构造器。字段、排序方向与表名均校验，值一律使用占位符绑定。
type Query struct {
	exec      queryExecer
	prefix    string
	loc       *time.Location
	logical   string
	table     string
	wheres    []string
	params    []any
	joins     []string
	order     []string
	limit     string
	forUpdate bool
	err       error
}

func (q *Query) fail(err error) *Query {
	if q.err == nil {
		q.err = err
	}
	return q
}

// LeftJoin 添加受控标识符组成的左连接。
func (q *Query) LeftJoin(table, left, right string) *Query {
	if !identPattern.MatchString(table) || !fieldPattern.MatchString(left) || !fieldPattern.MatchString(right) {
		return q.fail(errors.New("invalid join identifier"))
	}
	q.joins = append(q.joins, "LEFT JOIN `"+q.prefix+table+"` ON "+left+" = "+right)
	return q
}

// Where 添加单条比较条件。
func (q *Query) Where(field, op string, value any) *Query {
	op = strings.ToUpper(strings.TrimSpace(op))
	if !fieldPattern.MatchString(field) || !allowedOps[op] {
		return q.fail(errors.New("invalid where condition"))
	}
	q.wheres = append(q.wheres, field+" "+op+" ?")
	q.params = append(q.params, normalizeTimeParam(value, q.loc))
	return q
}

// WhereIn 添加 IN 条件；空集合始终为假，不生成非法 SQL。
func (q *Query) WhereIn(field string, values []any) *Query {
	if !fieldPattern.MatchString(field) {
		return q.fail(errors.New("invalid field"))
	}
	if len(values) == 0 {
		q.wheres = append(q.wheres, "1 = 0")
		return q
	}
	marks := make([]string, len(values))
	for i := range values {
		marks[i] = "?"
		q.params = append(q.params, normalizeTimeParam(values[i], q.loc))
	}
	q.wheres = append(q.wheres, field+" IN ("+strings.Join(marks, ",")+")")
	return q
}

// LikeAny 对多字段做包含匹配，先转义 LIKE 通配符防止数据枚举。
func (q *Query) LikeAny(fields []string, value string) *Query {
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)
	parts := make([]string, 0, len(fields))
	for _, field := range fields {
		if !fieldPattern.MatchString(field) {
			return q.fail(errors.New("invalid field"))
		}
		parts = append(parts, field+" LIKE ?")
		q.params = append(q.params, "%"+escaped+"%")
	}
	if len(parts) == 0 {
		return q.fail(errors.New("like fields required"))
	}
	q.wheres = append(q.wheres, "("+strings.Join(parts, " OR ")+")")
	return q
}

// WhereMap 按字段名排序后追加等值条件，保证生成的 SQL 稳定。
func (q *Query) WhereMap(m map[string]any) *Query {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		q.Where(k, "=", m[k])
	}
	return q
}

// WhereAnyGroups 添加“任一分支满足即可”的复合条件；每个分支内部为 AND。
func (q *Query) WhereAnyGroups(groups [][]Cond) *Query {
	parts := make([]string, 0, len(groups))
	var extra []any
	for _, group := range groups {
		conds := make([]string, 0, len(group))
		for _, c := range group {
			op := strings.ToUpper(strings.TrimSpace(c.Op))
			if !fieldPattern.MatchString(c.Field) || !allowedOps[op] {
				return q.fail(errors.New("invalid grouped condition"))
			}
			conds = append(conds, c.Field+" "+op+" ?")
			extra = append(extra, normalizeTimeParam(c.Value, q.loc))
		}
		if len(conds) > 0 {
			parts = append(parts, "("+strings.Join(conds, " AND ")+")")
		}
	}
	if len(parts) == 0 {
		q.wheres = append(q.wheres, "1 = 0")
		return q
	}
	q.wheres = append(q.wheres, "("+strings.Join(parts, " OR ")+")")
	q.params = append(q.params, extra...)
	return q
}

// OrderBy 追加排序字段，方向仅允许白名单映射后的 ASC/DESC。
func (q *Query) OrderBy(field, dir string) *Query {
	if !fieldPattern.MatchString(field) {
		return q.fail(errors.New("invalid order field"))
	}
	if strings.ToUpper(strings.TrimSpace(dir)) != "ASC" {
		dir = "DESC"
	}
	q.order = append(q.order, field+" "+dir)
	return q
}

// Limit 设置分页窗口，LIMIT/OFFSET 均以整型输出。
func (q *Query) Limit(limit, offset int) *Query {
	if limit < 1 {
		limit = 1
	}
	if offset < 0 {
		offset = 0
	}
	q.limit = " LIMIT " + strconv.Itoa(offset) + "," + strconv.Itoa(limit)
	return q
}

// ForUpdate 在事务内为查询加行锁。
func (q *Query) ForUpdate() *Query {
	q.forUpdate = true
	return q
}

func (q *Query) buildFrom() string {
	return " FROM `" + q.table + "`" + strings.Join(q.joins, "")
}

func (q *Query) buildWhere() string {
	if len(q.wheres) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(q.wheres, " AND ")
}

func buildFields(fields []string) (string, error) {
	if len(fields) == 0 || (len(fields) == 1 && fields[0] == "*") {
		return "*", nil
	}
	for _, field := range fields {
		if !fieldPattern.MatchString(field) {
			return "", errors.New("invalid field list")
		}
	}
	return strings.Join(fields, ","), nil
}

// Select 执行查询并返回全部行。
func (q *Query) Select(ctx context.Context, fields ...string) ([]Row, error) {
	if q.err != nil {
		return nil, q.err
	}
	fieldSQL, err := buildFields(fields)
	if err != nil {
		return nil, err
	}
	query := "SELECT " + fieldSQL + q.buildFrom() + q.buildWhere()
	if len(q.order) > 0 {
		query += " ORDER BY " + strings.Join(q.order, ", ")
	}
	query += q.limit
	if q.forUpdate {
		query += " FOR UPDATE"
	}
	rows, err := q.exec.QueryContext(ctx, query, q.params...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []Row
	for rows.Next() {
		values := make([]any, len(columns))
		ptrs := make([]any, len(columns))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make(Row, len(columns)+1)
		for i, col := range columns {
			switch v := values[i].(type) {
			case []byte:
				row[col] = string(v)
			case time.Time:
				row[col] = fromSiteWallClock(v, q.loc)
			default:
				row[col] = v
			}
		}
		row[rowLocationKey] = normalizeLocation(q.loc)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// First 只返回首行，无结果时返回 nil。
func (q *Query) First(ctx context.Context, fields ...string) (Row, error) {
	if q.err != nil {
		return nil, q.err
	}
	q.limit = " LIMIT 1"
	rows, err := q.Select(ctx, fields...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// Value 返回首行指定列；无结果或 NULL 返回 nil。
func (q *Query) Value(ctx context.Context, field string) (any, error) {
	row, err := q.First(ctx, field)
	if err != nil || row == nil {
		return nil, err
	}
	return row[field], nil
}

// Count 统计当前条件匹配的行数。
func (q *Query) Count(ctx context.Context) (int64, error) {
	if q.err != nil {
		return 0, q.err
	}
	query := "SELECT COUNT(*) AS cb_cnt" + q.buildFrom() + q.buildWhere()
	var n int64
	if err := q.exec.QueryRowContext(ctx, query, q.params...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// CountsBy 在数据库侧按字段分组聚合，避免把整表加载到内存。
func (q *Query) CountsBy(ctx context.Context, field string) (map[string]int64, error) {
	if q.err != nil {
		return nil, q.err
	}
	if !fieldPattern.MatchString(field) {
		return nil, errors.New("invalid group field")
	}
	query := "SELECT " + field + " AS cb_group, COUNT(*) AS cb_count" + q.buildFrom() + q.buildWhere() + " GROUP BY " + field
	rows, err := q.exec.QueryContext(ctx, query, q.params...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var group any
		var count int64
		if err := rows.Scan(&group, &count); err != nil {
			return nil, err
		}
		key := ""
		switch v := group.(type) {
		case []byte:
			key = string(v)
		case nil:
		case time.Time:
			key = fromSiteWallClock(v, q.loc).Format("2006-01-02 15:04:05")
		default:
			key = fmt.Sprint(v)
		}
		out[key] = count
	}
	return out, rows.Err()
}

func sortedColumnData(data map[string]any) ([]string, error) {
	cols := make([]string, 0, len(data))
	for col := range data {
		if !identPattern.MatchString(col) {
			return nil, errors.New("invalid column identifier")
		}
		cols = append(cols, col)
	}
	sort.Strings(cols)
	return cols, nil
}

// Insert 插入一行并返回自增主键。审计日志允许插入但禁止改删。
func (q *Query) Insert(ctx context.Context, data map[string]any) (int64, error) {
	if q.err != nil {
		return 0, q.err
	}
	if len(data) == 0 {
		return 0, errors.New("insert requires data")
	}
	cols, err := sortedColumnData(data)
	if err != nil {
		return 0, err
	}
	quoted := make([]string, len(cols))
	marks := make([]string, len(cols))
	params := make([]any, len(cols))
	for i, col := range cols {
		quoted[i] = "`" + col + "`"
		marks[i] = "?"
		params[i] = normalizeTimeParam(data[col], q.loc)
	}
	query := "INSERT INTO `" + q.table + "` (" + strings.Join(quoted, ",") + ") VALUES (" + strings.Join(marks, ",") + ")"
	res, err := q.exec.ExecContext(ctx, query, params...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Update 按已设置条件更新；logs 表在构造器层被拒绝。
func (q *Query) Update(ctx context.Context, data map[string]any) (int64, error) {
	if q.err != nil {
		return 0, q.err
	}
	if err := guardLogs(q.logical, "UPDATE"); err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, errors.New("update requires data")
	}
	cols, err := sortedColumnData(data)
	if err != nil {
		return 0, err
	}
	sets := make([]string, len(cols))
	params := make([]any, 0, len(cols)+len(q.params))
	for i, col := range cols {
		sets[i] = "`" + col + "` = ?"
		params = append(params, normalizeTimeParam(data[col], q.loc))
	}
	params = append(params, q.params...)
	query := "UPDATE `" + q.table + "` SET " + strings.Join(sets, ",") + q.buildWhere()
	if q.limit != "" {
		// MySQL 的 UPDATE ORDER BY/LIMIT 只用于维护类受控更新。
		query += q.limit
	}
	res, err := q.exec.ExecContext(ctx, query, params...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Upsert 按唯一键原子插入或更新；审计日志禁止 UPSERT。
func (q *Query) Upsert(ctx context.Context, data map[string]any, updateFields []string) (int64, error) {
	if q.err != nil {
		return 0, q.err
	}
	if err := guardLogs(q.logical, "UPSERT"); err != nil {
		return 0, err
	}
	if len(data) == 0 || len(updateFields) == 0 {
		return 0, errors.New("upsert requires data and update fields")
	}
	cols, err := sortedColumnData(data)
	if err != nil {
		return 0, err
	}
	quoted := make([]string, len(cols))
	marks := make([]string, len(cols))
	params := make([]any, len(cols))
	for i, col := range cols {
		quoted[i] = "`" + col + "`"
		marks[i] = "?"
		params[i] = normalizeTimeParam(data[col], q.loc)
	}
	updates := make([]string, 0, len(updateFields))
	for _, field := range updateFields {
		if !identPattern.MatchString(field) {
			return 0, errors.New("invalid upsert field")
		}
		if _, ok := data[field]; !ok {
			return 0, errors.New("upsert field is absent from data")
		}
		updates = append(updates, "`"+field+"` = VALUES(`"+field+"`)")
	}
	query := "INSERT INTO `" + q.table + "` (" + strings.Join(quoted, ",") + ") VALUES (" + strings.Join(marks, ",") + ") ON DUPLICATE KEY UPDATE " + strings.Join(updates, ",")
	res, err := q.exec.ExecContext(ctx, query, params...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Increment 原子增加正整数值并返回新值，依赖 LAST_INSERT_ID 表达式避免读改写竞态。
func (q *Query) Increment(ctx context.Context, col string, delta int64) (int64, error) {
	if q.err != nil {
		return 0, q.err
	}
	if err := guardLogs(q.logical, "UPDATE"); err != nil {
		return 0, err
	}
	if !identPattern.MatchString(col) || delta <= 0 {
		return 0, errors.New("increment requires column and positive delta")
	}
	params := append([]any{delta}, q.params...)
	query := "UPDATE `" + q.table + "` SET `" + col + "` = LAST_INSERT_ID(`" + col + "` + ?)" + q.buildWhere()
	res, err := q.exec.ExecContext(ctx, query, params...)
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected < 1 {
		return 0, sql.ErrNoRows
	}
	return res.LastInsertId()
}

// Delete 按已设条件删除；logs 表只能走到期清理专用通道。
func (q *Query) Delete(ctx context.Context) (int64, error) {
	if q.err != nil {
		return 0, q.err
	}
	if err := guardLogs(q.logical, "DELETE"); err != nil {
		return 0, err
	}
	query := "DELETE FROM `" + q.table + "`" + q.buildWhere() + q.limit
	res, err := q.exec.ExecContext(ctx, query, q.params...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

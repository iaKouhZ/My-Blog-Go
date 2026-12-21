package app

import (
	"time"

	"myblog/internal/store"
)

// User 对应用户表一行；展示层不直接接触数据库驱动类型。
type User struct {
	ID                uint64
	Username          string
	Nickname          string
	Password          string
	Email             string
	Phone             string
	Avatar            string
	Signature         string
	Role              string
	Status            int
	IsBanned          bool
	IsDeleted         bool
	PasswordChangedAt *time.Time
	LoginFail         uint64
	LockedUntil       *time.Time
	CreatedAt         time.Time
}

// int64ToUint64 把数据库自增 ID 等有符号整数转为非负 uint64；负数视为无效值归零，避免环绕成巨大 ID。
func int64ToUint64(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

// rowUint64 读取无符号整数字段，复用 int64ToUint64 的非负校验。
func rowUint64(row store.Row, key string) uint64 {
	return int64ToUint64(row.Int64(key))
}

func userFromRow(row store.Row) *User {
	if row == nil {
		return nil
	}
	u := &User{
		ID:        rowUint64(row, "id"),
		Username:  row.Str("username"),
		Nickname:  row.Str("nickname"),
		Password:  row.Str("password"),
		Email:     row.Str("email"),
		Phone:     row.Str("phone"),
		Avatar:    row.Str("avatar"),
		Signature: row.Str("signature"),
		Role:      row.Str("role"),
		Status:    row.Int("status"),
		IsBanned:  row.Bool("is_banned"),
		IsDeleted: row.Bool("is_deleted"),
		LoginFail: rowUint64(row, "login_fail"),
		CreatedAt: row.Time("created_at"),
	}
	if t := row.Time("password_changed_at"); !t.IsZero() {
		u.PasswordChangedAt = &t
	}
	if t := row.Time("locked_until"); !t.IsZero() {
		u.LockedUntil = &t
	}
	return u
}

// DisplayName 返回优先昵称的展示名，空昵称回退用户名。
func (u *User) DisplayName() string {
	if u == nil {
		return ""
	}
	if u.Nickname != "" {
		return u.Nickname
	}
	return u.Username
}

// Category 对应分类。
type Category struct {
	ID          uint64
	Name        string
	Slug        string
	Description string
	Sort        int
	Count       int
}

func categoryFromRow(row store.Row) *Category {
	if row == nil {
		return nil
	}
	return &Category{ID: rowUint64(row, "id"), Name: row.Str("name"), Slug: row.Str("slug"), Description: row.Str("description"), Sort: row.Int("sort"), Count: row.Int("count")}
}

// Post 对应文章/独立页面；正文始终为 Markdown 原文。
type Post struct {
	ID           uint64
	AuthorID     uint64
	Title        string
	Slug         string
	Content      string
	Excerpt      string
	CategoryID   uint64
	Cover        string
	Status       string
	IsPage       bool
	IsTop        bool
	Views        uint64
	CreatedAt    time.Time
	UpdatedAt    time.Time
	Author       *User
	Category     *Category
	CommentCount int
	Revision     string
}

func postFromRow(row store.Row) *Post {
	if row == nil {
		return nil
	}
	return &Post{
		ID:         rowUint64(row, "id"),
		AuthorID:   rowUint64(row, "author_id"),
		Title:      row.Str("title"),
		Slug:       row.Str("slug"),
		Content:    row.Str("content"),
		Excerpt:    row.Str("excerpt"),
		CategoryID: rowUint64(row, "category_id"),
		Cover:      row.Str("cover"),
		Status:     row.Str("status"),
		IsPage:     row.Bool("is_page"),
		IsTop:      row.Bool("is_top"),
		Views:      rowUint64(row, "views"),
		CreatedAt:  row.Time("created_at"),
		UpdatedAt:  row.Time("updated_at"),
	}
}

// Comment 对应评论；Author 为展示用作者快照。
type Comment struct {
	ID        uint64
	PostID    uint64
	UserID    uint64
	ParentID  uint64
	Content   string
	Status    string
	CreatedAt time.Time
	Author    *User
	PostTitle string
	PostSlug  string
	Parent    *Comment
}

func commentFromRow(row store.Row) *Comment {
	if row == nil {
		return nil
	}
	return &Comment{
		ID:        rowUint64(row, "id"),
		PostID:    rowUint64(row, "post_id"),
		UserID:    rowUint64(row, "user_id"),
		ParentID:  rowUint64(row, "parent_id"),
		Content:   row.Str("content"),
		Status:    row.Str("status"),
		CreatedAt: row.Time("created_at"),
	}
}

// LogEntry 对应只增不改的审计日志。
type LogEntry struct {
	ID        uint64
	UserID    uint64
	Role      string
	Category  string
	Action    string
	Result    string
	Detail    string
	IP        string
	UA        string
	CreatedAt time.Time
}

func logFromRow(row store.Row) *LogEntry {
	if row == nil {
		return nil
	}
	return &LogEntry{
		ID:        rowUint64(row, "id"),
		UserID:    rowUint64(row, "user_id"),
		Role:      row.Str("role"),
		Category:  row.Str("category"),
		Action:    row.Str("action"),
		Result:    row.Str("result"),
		Detail:    row.Str("detail"),
		IP:        row.Str("ip"),
		UA:        row.Str("ua"),
		CreatedAt: row.Time("created_at"),
	}
}

// Flash 是一次性提示消息。
type Flash struct {
	Type string
	Text string
}

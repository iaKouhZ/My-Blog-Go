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

func userFromRow(row store.Row) *User {
	if row == nil {
		return nil
	}
	u := &User{
		ID:        uint64(row.Int64("id")),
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
		LoginFail: uint64(row.Int64("login_fail")),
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
	return &Category{ID: uint64(row.Int64("id")), Name: row.Str("name"), Slug: row.Str("slug"), Description: row.Str("description"), Sort: row.Int("sort"), Count: row.Int("count")}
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
		ID:         uint64(row.Int64("id")),
		AuthorID:   uint64(row.Int64("author_id")),
		Title:      row.Str("title"),
		Slug:       row.Str("slug"),
		Content:    row.Str("content"),
		Excerpt:    row.Str("excerpt"),
		CategoryID: uint64(row.Int64("category_id")),
		Cover:      row.Str("cover"),
		Status:     row.Str("status"),
		IsPage:     row.Bool("is_page"),
		IsTop:      row.Bool("is_top"),
		Views:      uint64(row.Int64("views")),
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
		ID:        uint64(row.Int64("id")),
		PostID:    uint64(row.Int64("post_id")),
		UserID:    uint64(row.Int64("user_id")),
		ParentID:  uint64(row.Int64("parent_id")),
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
		ID:        uint64(row.Int64("id")),
		UserID:    uint64(row.Int64("user_id")),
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

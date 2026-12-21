package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"myblog/internal/store"
)

type postPageResult struct {
	Posts      []*Post
	Total      int64
	Page       int
	TotalPages int
}

func (s *reqState) maskDeletedAuthor(u *User) *User {
	if u == nil || !u.IsDeleted {
		return u
	}
	label := s.themeT("theme.front.deleted_user", nil, "用户已注销")
	copied := *u
	copied.Nickname = label
	copied.Username = label
	copied.Avatar = ""
	copied.Signature = ""
	return &copied
}

// postsPage 实现公开列表查询基线：仅 published 且非独立页面，按置顶/时间排序并附加作者分类。
func (s *reqState) postsPage(page int, conds []store.Cond, keyword string) (postPageResult, error) {
	perPage := s.optInt("posts_per_page", 10)
	if perPage < 1 {
		perPage = 10
	}
	if perPage > 100 {
		perPage = 100
	}
	base := func() *store.Query {
		q := s.app.db.Query("posts").Where("status", "=", "published").Where("is_page", "=", 0)
		for _, c := range conds {
			q.Where(c.Field, c.Op, c.Value)
		}
		if keyword != "" {
			q.LikeAny([]string{"title", "content", "excerpt"}, keyword)
		}
		return q
	}
	total, err := base().Count(s.ctx)
	if err != nil {
		return postPageResult{}, err
	}
	totalPages := int((total + int64(perPage) - 1) / int64(perPage))
	if totalPages < 1 {
		totalPages = 1
	}
	if page < 1 {
		page = 1
	}
	if page > totalPages {
		page = totalPages
	}
	rows, err := base().OrderBy("is_top", "DESC").OrderBy("created_at", "DESC").OrderBy("id", "DESC").Limit(perPage, (page-1)*perPage).Select(s.ctx)
	if err != nil {
		return postPageResult{}, err
	}
	posts := make([]*Post, 0, len(rows))
	for _, row := range rows {
		posts = append(posts, postFromRow(row))
	}
	if err := s.attachPostAuthors(posts); err != nil {
		return postPageResult{}, err
	}
	return postPageResult{Posts: posts, Total: total, Page: page, TotalPages: totalPages}, nil
}

func (s *reqState) attachPostAuthors(posts []*Post) error {
	if len(posts) == 0 {
		return nil
	}
	uidSet := map[uint64]bool{}
	cidSet := map[uint64]bool{}
	for _, p := range posts {
		if p.AuthorID > 0 {
			uidSet[p.AuthorID] = true
		}
		if p.CategoryID > 0 {
			cidSet[p.CategoryID] = true
		}
	}
	users := map[uint64]*User{}
	if len(uidSet) > 0 {
		vals := make([]any, 0, len(uidSet))
		for id := range uidSet {
			vals = append(vals, id)
		}
		rows, err := s.app.db.Query("users").WhereIn("id", vals).Select(s.ctx, "id", "username", "nickname", "avatar", "signature", "is_deleted")
		if err != nil {
			return err
		}
		for _, row := range rows {
			u := userFromRow(row)
			users[u.ID] = s.maskDeletedAuthor(u)
		}
	}
	cats := map[uint64]*Category{}
	if len(cidSet) > 0 {
		vals := make([]any, 0, len(cidSet))
		for id := range cidSet {
			vals = append(vals, id)
		}
		rows, err := s.app.db.Query("categories").WhereIn("id", vals).Select(s.ctx, "id", "name", "slug", "description", "sort")
		if err != nil {
			return err
		}
		for _, row := range rows {
			c := categoryFromRow(row)
			cats[c.ID] = c
		}
	}
	for _, post := range posts {
		if u, ok := users[post.AuthorID]; ok && u != nil {
			post.Author = u
		} else {
			post.Author = &User{Nickname: s.themeT("theme.front.unknown_user", nil, "未知"), Avatar: ""}
		}
		post.Category = cats[post.CategoryID]
	}
	return nil
}

type commentPageResult struct {
	Comments []*Comment
	Total    int64
	Page     int
	Pages    int
}

const commentsPerPage = 50

func (s *reqState) visibleComments(postID, userID uint64) *store.Query {
	q := s.app.db.Query("comments").Where("post_id", "=", postID)
	if userID > 0 {
		q.WhereAnyGroups([][]store.Cond{
			{{Field: "status", Op: "=", Value: "published"}},
			{{Field: "status", Op: "=", Value: "pending"}, {Field: "user_id", Op: "=", Value: userID}},
		})
	} else {
		q.Where("status", "=", "published")
	}
	return q
}

func (s *reqState) commentsPage(postID, userID uint64, page int) (commentPageResult, error) {
	total, err := s.visibleComments(postID, userID).Count(s.ctx)
	if err != nil {
		return commentPageResult{}, err
	}
	pages := int((total + commentsPerPage - 1) / commentsPerPage)
	if pages < 1 {
		pages = 1
	}
	if page < 1 {
		page = 1
	}
	if page > pages {
		page = pages
	}
	rows, err := s.visibleComments(postID, userID).OrderBy("created_at", "ASC").OrderBy("id", "ASC").Limit(commentsPerPage, (page-1)*commentsPerPage).Select(s.ctx)
	if err != nil {
		return commentPageResult{}, err
	}
	out := make([]*Comment, 0, len(rows))
	for _, row := range rows {
		out = append(out, commentFromRow(row))
	}
	if err := s.attachCommentAuthors(out); err != nil {
		return commentPageResult{}, err
	}
	return commentPageResult{Comments: out, Total: total, Page: page, Pages: pages}, nil
}

func (s *reqState) attachCommentAuthors(comments []*Comment) error {
	if len(comments) == 0 {
		return nil
	}
	idSet := map[uint64]bool{}
	for _, c := range comments {
		idSet[c.UserID] = true
	}
	vals := make([]any, 0, len(idSet))
	for id := range idSet {
		vals = append(vals, id)
	}
	rows, err := s.app.db.Query("users").WhereIn("id", vals).Select(s.ctx, "id", "nickname", "avatar", "is_deleted")
	if err != nil {
		return err
	}
	users := map[uint64]*User{}
	for _, row := range rows {
		u := userFromRow(row)
		users[u.ID] = s.maskDeletedAuthor(u)
	}
	for _, c := range comments {
		if u := users[c.UserID]; u != nil {
			c.Author = u
		} else {
			c.Author = &User{Nickname: s.themeT("theme.front.default_nickname", nil, "用户")}
		}
	}
	return nil
}

func (s *reqState) commentPageOf(c *Comment, userID uint64) int {
	q := s.visibleComments(c.PostID, userID).WhereAnyGroups([][]store.Cond{
		{{Field: "created_at", Op: "<", Value: c.CreatedAt}},
		{{Field: "created_at", Op: "=", Value: c.CreatedAt}, {Field: "id", Op: "<=", Value: c.ID}},
	})
	pos, err := q.Count(s.ctx)
	if err != nil {
		s.app.logError("comment page lookup failed", err)
		return 1
	}
	page := int((pos + commentsPerPage - 1) / commentsPerPage)
	if page < 1 {
		page = 1
	}
	return page
}

func (s *reqState) categoryBySlug(slug string) *Category {
	row, err := s.app.db.Query("categories").Where("slug", "=", slug).First(s.ctx)
	if err != nil {
		s.app.logError("load category failed", err)
		return nil
	}
	return categoryFromRow(row)
}

func (s *reqState) categoryByID(id uint64) *Category {
	if id == 0 {
		return nil
	}
	row, err := s.app.db.Query("categories").Where("id", "=", id).First(s.ctx)
	if err != nil {
		s.app.logError("load category failed", err)
		return nil
	}
	return categoryFromRow(row)
}

// postRevision 哈希编辑表单拿到时的完整快照，乐观锁防止覆盖并发编辑。
func postRevision(p *Post, inNav bool) string {
	if p == nil {
		return ""
	}
	payload := struct {
		ID         uint64 `json:"id"`
		AuthorID   uint64 `json:"author_id"`
		Title      string `json:"title"`
		Slug       string `json:"slug"`
		Content    string `json:"content"`
		Excerpt    string `json:"excerpt"`
		CategoryID uint64 `json:"category_id"`
		Cover      string `json:"cover"`
		Status     string `json:"status"`
		IsPage     bool   `json:"is_page"`
		Created    string `json:"created_at"`
		Updated    string `json:"updated_at"`
		InNav      bool   `json:"in_nav"`
	}{p.ID, p.AuthorID, p.Title, p.Slug, p.Content, p.Excerpt, p.CategoryID, p.Cover, p.Status, p.IsPage, p.CreatedAt.Format("2006-01-02 15:04:05"), p.UpdatedAt.Format("2006-01-02 15:04:05"), inNav}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func isDigits(v string) bool {
	if v == "" {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// navContains 判断页面是否在侧边栏导航清单中。
// nav_page_ids 由后台以 JSON 数字数组写入，必须走 parseNavIDs 统一解析，
// 否则按 []string 解码会永远得到空列表，导致导航消失与编辑页误报冲突。
func (s *reqState) navContains(id uint64) bool {
	for _, n := range parseNavIDs(s.opt("nav_page_ids", "")) {
		if n == id {
			return true
		}
	}
	return false
}

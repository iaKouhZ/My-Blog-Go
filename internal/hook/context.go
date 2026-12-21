package hook

import "context"

// ownerKey 是未导出的上下文键类型，避免与其他包写入的键冲突。
type ownerKey struct{}

// WithOwner 返回携带归属 slug 的派生上下文；空 slug 表示内核归属。
//
// 每次调用都会写入新值（包括空值），因此内核回调不会意外继承调用方插件的归属。
// 派生上下文不可变，回调返回、报错或 panic 后调用方上下文自然保持原值，无需手工恢复。
func WithOwner(ctx context.Context, owner string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ownerKey{}, owner)
}

// OwnerFromContext 读取上下文中的归属 slug；没有归属时返回空字符串（内核）。
func OwnerFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(ownerKey{}).(string); ok {
		return v
	}
	return ""
}

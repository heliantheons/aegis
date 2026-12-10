package idp

import "strings"

// NormalizePasswordPrincipal 只去掉首尾空白，保留 Hermes 匹配账号所用的大小写。
func NormalizePasswordPrincipal(principal string) string {
	return strings.TrimSpace(principal)
}

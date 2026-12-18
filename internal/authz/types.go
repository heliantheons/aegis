// Package authz 实现按服务隔离的两阶段关系图与按位分发权限引擎。
package authz

import (
	"context"
	"errors"
	"strings"
)

const (
	defaultMaxDepth      = 16
	defaultUserCacheSize = 65536
	defaultMaxPaths      = 64
	userPrefix           = "user:"
	servicePrefix        = "service:"
)

var (
	// ErrInvalidInput 表示请求或数据格式非法。
	ErrInvalidInput = errors.New("invalid authz input")
	// ErrPolicyCycle 表示策略 @ 引用存在环。
	ErrPolicyCycle = errors.New("policy reference cycle")
	// ErrUnknownPolicy 表示引用了不存在的策略。
	ErrUnknownPolicy = errors.New("unknown policy reference")
	// ErrNotReady 表示服务的内存权限图尚未就绪。
	ErrNotReady = errors.New("authz graph not ready")
)

// EdgeKind 表示权限图中的边类型。
type EdgeKind uint8

const (
	// EdgeLink 相位 1 普通聚合边（任意非 @、非 * 业务边名）。
	EdgeLink EdgeKind = iota + 1
	// EdgePolicy 赋权跃迁边（@<policy_id>）。
	EdgePolicy
	// EdgePass 相位 2 权限透传边（*）。
	EdgePass
)

// String 返回边类型的可读名称。
func (k EdgeKind) String() string {
	switch k {
	case EdgeLink:
		return "link"
	case EdgePolicy:
		return "policy"
	case EdgePass:
		return "pass"
	default:
		return "unknown"
	}
}

// ChangeKind 表示同步水位中的实体种类。
type ChangeKind uint8

const (
	// ChangePolicy 策略变更。
	ChangePolicy ChangeKind = 1
	// ChangeEdge 关系边变更。
	ChangeEdge ChangeKind = 2
)

// ChangeOp 表示同步水位中的操作类型。
type ChangeOp uint8

const (
	// OpUpsert 新增或更新。
	OpUpsert ChangeOp = 1
	// OpDelete 删除。
	OpDelete ChangeOp = 2
)

// Policy 表示服务内一条预制常驻 scope 策略包。
type Policy struct {
	ID     string   `json:"policy_id"`
	Scopes []string `json:"scopes"`
}

// Edge 表示一条有向关系边（常驻边与请求临时 edges 共用同一结构）。
type Edge struct {
	Entity    string `json:"entity"`
	Relation  string `json:"relation"`
	Target    string `json:"target"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

// Change 表示 t_authz_change 中的单条增量同步记录。
type Change struct {
	Seq        uint64
	ServiceID  string
	Kind       ChangeKind
	Op         ChangeOp
	IsSkeleton bool
	EntityKey  string
}

// SnapshotData 表示加载单个服务权限图所需的初始数据。
// 当 UserEdges 非 nil 时，引擎会在加载后将其一并预热进分片用户缓存（适用于中小服务零回源）。
type SnapshotData struct {
	Seq           uint64
	Policies      []Policy
	SkeletonEdges []Edge
	UserEdges     map[string][]Edge
}

// Loader 定义引擎从上游真源（如 Hermes gRPC）加载权限数据的抽象。
type Loader interface {
	LoadService(ctx context.Context, serviceID string) (*SnapshotData, error)
	LoadUserEdges(ctx context.Context, serviceID, entity string) ([]Edge, error)
	ListChanges(ctx context.Context, serviceID string, afterSeq uint64) (changes []Change, needReload bool, err error)
}

// CheckReq 单点可达性检查请求。
type CheckReq struct {
	Actor  string `json:"actor"`
	App    string `json:"app,omitempty"`
	Scope  string `json:"scope"`
	Target string `json:"target"`
	Edges  []Edge `json:"edges,omitempty"`
}

// Item 批量检查中的单个目标项。
type Item struct {
	Scope  string `json:"scope"`
	Target string `json:"target"`
}

// BatchReq 批量可达性检查请求。
type BatchReq struct {
	Actor string `json:"actor"`
	App   string `json:"app,omitempty"`
	Edges []Edge `json:"edges,omitempty"`
	Items []Item `json:"items"`
}

// ScopeMode 表示列表下推模式。
type ScopeMode string

const (
	// ModeNone 无权，业务层直接返回空列表。
	ModeNone ScopeMode = "none"
	// ModeAll 命中通配根，业务层无需附加权限 WHERE。
	ModeAll ScopeMode = "all"
	// ModeScoped 按前缀边界集合下推 SQL WHERE。
	ModeScoped ScopeMode = "scoped"
)

// ScopeReq 列表下推边界查询请求。
type ScopeReq struct {
	Actor    string   `json:"actor"`
	App      string   `json:"app,omitempty"`
	Scope    string   `json:"scope"`
	Prefixes []string `json:"prefixes"`
	Edges    []Edge   `json:"edges,omitempty"`
}

// ScopeResp 列表下推边界响应。
type ScopeResp struct {
	Mode    ScopeMode           `json:"mode"`
	Targets map[string][]string `json:"targets,omitempty"`
}

// ExplainReq 管理端路径诊断请求。
type ExplainReq struct {
	Actor  string `json:"actor"`
	App    string `json:"app,omitempty"`
	Scope  string `json:"scope"`
	Target string `json:"target"`
	Edges  []Edge `json:"edges,omitempty"`
}

// PathHop 表示诊断链路中的单跳边。
type PathHop struct {
	From     string   `json:"from"`
	Relation string   `json:"relation"`
	To       string   `json:"to"`
	Kind     EdgeKind `json:"kind"`
	Overlay  bool     `json:"overlay,omitempty"`
}

// ExplainPath 表示一条完整的命中计算链路。
type ExplainPath struct {
	PolicyID     string    `json:"policy_id"`
	MatchedScope string    `json:"matched_scope"`
	WildcardRoot string    `json:"wildcard_root,omitempty"`
	Hops         []PathHop `json:"hops"`
}

// ExplainResp 管理端路径诊断响应。
type ExplainResp struct {
	Allowed      bool          `json:"allowed"`
	Seq          uint64        `json:"seq"`
	AppAllowed   bool          `json:"app_allowed"`
	Paths        []ExplainPath `json:"paths,omitempty"`
	ExpiredEdges int           `json:"expired_edges,omitempty"`
	Reason       string        `json:"reason,omitempty"`
}

// classifyRelation 解析边类型；对于 @<policy_id> 返回策略 ID。
func classifyRelation(rel string) (EdgeKind, string, bool) {
	if rel == "" || hasWhitespace(rel) {
		return 0, "", false
	}
	if rel == "*" {
		return EdgePass, "", true
	}
	if strings.HasPrefix(rel, "@") {
		pid := rel[1:]
		if !validPolicyID(pid) {
			return 0, "", false
		}
		return EdgePolicy, pid, true
	}
	return EdgeLink, "", true
}

func validEntity(s string) bool {
	if s == "" || hasWhitespace(s) {
		return false
	}
	idx := strings.IndexByte(s, ':')
	return idx > 0 && idx < len(s)-1
}

func validScope(s string) bool {
	if s == "" || hasWhitespace(s) {
		return false
	}
	if s == "*" {
		return true
	}
	if s[0] == '/' || s[len(s)-1] == '/' || strings.Contains(s, "//") {
		return false
	}
	return true
}

func validPolicyID(s string) bool {
	if s == "" || hasWhitespace(s) {
		return false
	}
	return !strings.ContainsAny(s, "@/")
}

func hasWhitespace(s string) bool {
	return strings.ContainsAny(s, " \t\n\r\f\v")
}

func isUserEntity(entity string) bool {
	return strings.HasPrefix(entity, userPrefix)
}

func typeWildcard(entity string) string {
	idx := strings.IndexByte(entity, ':')
	if idx <= 0 {
		return ""
	}
	return entity[:idx+1] + "*"
}

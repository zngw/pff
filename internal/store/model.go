package store

import "strings"

// KeyEntry 是受管理的 SSH 私钥，供转发配置引用
type KeyEntry struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Content   string `json:"content"`
	CreatedAt int64  `json:"created_at"`
}

// 本地监听地址可选值
const (
	ListenLoopback = "127.0.0.1" // 仅本机访问
	ListenAll      = "0.0.0.0"   // 所有网卡(局域网可访问)
)

// Forward 是一条端口转发配置，等价于:
//
//	ssh -N -L <ListenAddr>:<LocalPort>:<TargetAddr> <User>@<ServerAddr>
//
// 认证方式: Password 与 KeyID 二选一
type Forward struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Tags 是标签列表, 页面用英文逗号分隔录入
	Tags []string `json:"tags,omitempty"`
	// Tag 是旧版本的单标签字段, 仅用于兼容读取, 迁移后始终为空
	Tag string `json:"tag,omitempty"`
	// ListenAddr 是本地监听地址: 127.0.0.1(默认, 仅本机) 或 0.0.0.0(所有网卡)
	ListenAddr string `json:"listen_addr,omitempty"`
	LocalPort  int    `json:"local_port"`
	TargetAddr string `json:"target_addr"` // 远端目标, 如 localhost:5432
	ServerAddr string `json:"server_addr"` // SSH 服务器, 如 39.99.158.61:22
	User       string `json:"user"`
	Password   string `json:"password"`
	KeyID      string `json:"key_id"`
}

// ParseTags 把英文逗号分隔的输入拆成去重后的标签列表(保持首次出现顺序)
func ParseTags(raw string) []string {
	seen := make(map[string]bool)
	var tags []string
	for _, part := range strings.Split(raw, ",") {
		t := strings.TrimSpace(part)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		tags = append(tags, t)
	}
	return tags
}

// NormalizeTags 合并旧版 Tag 字段并清洗标签, 之后 Tag 置空
func (f *Forward) NormalizeTags() {
	all := strings.Join(f.Tags, ",")
	if f.Tag != "" {
		if all != "" {
			all += ","
		}
		all += f.Tag
	}
	f.Tags = ParseTags(all)
	f.Tag = ""
}

// TagList 返回标签列表, 兼容尚未迁移的旧版单标签数据
func (f Forward) TagList() []string {
	if len(f.Tags) > 0 {
		return f.Tags
	}
	return ParseTags(f.Tag)
}

// HasTag 判断转发是否带有指定标签
func (f Forward) HasTag(tag string) bool {
	for _, t := range f.TagList() {
		if t == tag {
			return true
		}
	}
	return false
}

// IsLocalDirect 表示未配置远程服务器, 直接在本地监听并转发到 TargetAddr
func (f Forward) IsLocalDirect() bool {
	return strings.TrimSpace(f.ServerAddr) == ""
}

// ListenHost 返回实际使用的本地监听地址, 空值或非法值按 127.0.0.1 处理
func (f Forward) ListenHost() string {
	if f.ListenAddr == ListenAll {
		return ListenAll
	}
	return ListenLoopback
}

// NormalizeListen 把非法或空的监听地址归一为默认 127.0.0.1
func (f *Forward) NormalizeListen() {
	if f.ListenAddr != ListenLoopback && f.ListenAddr != ListenAll {
		f.ListenAddr = ListenLoopback
	}
}

// StoreData 是加密存储到磁盘的完整数据
type StoreData struct {
	Hint     string     `json:"hint"`
	Keys     []KeyEntry `json:"keys"`
	Forwards []Forward  `json:"forwards"`
}

// normalize 把旧版单标签迁移到 Tags, 并清洗空白与重复标签
func (d *StoreData) normalize() {
	for i := range d.Forwards {
		d.Forwards[i].NormalizeTags()
		d.Forwards[i].NormalizeListen()
	}
}

// AuthLabel 返回认证方式的展示文本
func (f Forward) AuthLabel(keyNames map[string]string) string {
	if f.IsLocalDirect() {
		return "本地直接转发"
	}
	if f.KeyID != "" {
		if n, ok := keyNames[f.KeyID]; ok && n != "" {
			return "密钥: " + n
		}
		return "密钥(已删除)"
	}
	if f.Password != "" {
		return "密码"
	}
	return "未设置"
}

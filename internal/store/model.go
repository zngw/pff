package store

import (
	"strconv"
	"strings"
	"time"
)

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
	// SecurityTag 选择要应用的安全规则标签, 留空表示不使用安全规则
	SecurityTag string `json:"security_tag,omitempty"`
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

// HasTag 判断安全规则是否带有指定标签
func (r SecurityRule) HasTag(tag string) bool {
	for _, t := range r.Tags {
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

// NormalizeSecurityTag 清理安全规则标签
func (f *Forward) NormalizeSecurityTag() {
	f.SecurityTag = strings.TrimSpace(f.SecurityTag)
}

// 安全规则的动作
const (
	RuleAllow = "allow" // 允许(命中后放行, 不再匹配后续规则)
	RuleDeny  = "deny"  // 拒绝
	RuleLimit = "limit" // 限频(超过频率后拒绝)
)

// 安全规则的访问来源类型
const (
	SourceIPv4   = "ipv4"   // IPv4 网段, 如 0.0.0.0/0
	SourceIPv6   = "ipv6"   // IPv6 网段, 如 2001:db8:1428:57ab::/128
	SourceRegion = "region" // 区域: 国家/省/市, 空白项不判断
)

// 限频单位
const (
	RateSecond = "second"
	RateMinute = "minute"
	RateHour   = "hour"
)

// 区域规则归属地的查询方式
const (
	GeoModeOnline = "online" // 通过 https://ip.zengwu.com.cn 在线查询
	GeoModeLocal  = "local"  // 使用本地 ip2region 数据文件判断
)

// NormalizeGeoMode 把非法或空值归一为在线查询
func NormalizeGeoMode(mode string) string {
	if strings.TrimSpace(mode) == GeoModeLocal {
		return GeoModeLocal
	}
	return GeoModeOnline
}

// SecurityRule 是一条针对转发端口入站连接的安全规则, 按存储顺序依次匹配
type SecurityRule struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Action string `json:"action"` // allow / deny / limit
	Source string `json:"source"` // ipv4 / ipv6 / region
	// Tags 是规则标签, 转发列表通过「安全规则 Tag」选择要应用的规则
	Tags []string `json:"tags,omitempty"`
	// CIDR 是 IPv4/IPv6 网段, 单 IP 会补全为 /32 或 /128
	CIDR string `json:"cidr,omitempty"`
	// 区域规则的国家/省/市, 留空的项不参与判断
	Country  string `json:"country,omitempty"`
	Province string `json:"province,omitempty"`
	City     string `json:"city,omitempty"`
	// 限频次数与单位, 仅 Action 为 limit 时有效
	Rate     int    `json:"rate,omitempty"`
	RateUnit string `json:"rate_unit,omitempty"`
}

// RateWindow 返回限频规则的时间窗口, 非法单位按每分钟处理
func (r SecurityRule) RateWindow() time.Duration {
	switch r.RateUnit {
	case RateSecond:
		return time.Second
	case RateHour:
		return time.Hour
	default:
		return time.Minute
	}
}

// ActionText 返回动作的中文名称
func (r SecurityRule) ActionText() string {
	switch r.Action {
	case RuleDeny:
		return "拒绝"
	case RuleLimit:
		return "限频"
	default:
		return "允许"
	}
}

// SourceText 返回访问来源的中文名称
func (r SecurityRule) SourceText() string {
	switch r.Source {
	case SourceIPv4:
		return "IPv4"
	case SourceIPv6:
		return "IPv6"
	case SourceRegion:
		return "区域"
	default:
		return r.Source
	}
}

// MatchText 返回规则的匹配条件文本
func (r SecurityRule) MatchText() string {
	switch r.Source {
	case SourceIPv4, SourceIPv6:
		return r.CIDR
	case SourceRegion:
		parts := make([]string, 0, 3)
		for _, p := range []string{r.Country, r.Province, r.City} {
			if p != "" {
				parts = append(parts, p)
			}
		}
		if len(parts) == 0 {
			return "未设置"
		}
		return strings.Join(parts, " / ")
	default:
		return ""
	}
}

// RateText 返回限频描述的展示文本
func (r SecurityRule) RateText() string {
	if r.Action != RuleLimit {
		return ""
	}
	unit := "分钟"
	switch r.RateUnit {
	case RateSecond:
		unit = "秒"
	case RateHour:
		unit = "小时"
	}
	return strconv.Itoa(r.Rate) + " 次/" + unit
}

// Normalize 清洗规则字段并纠正常见非法值, 用于读取旧数据与保存前
func (r *SecurityRule) Normalize() {
	r.ID = strings.TrimSpace(r.ID)
	r.Name = strings.TrimSpace(r.Name)
	r.Tags = ParseTags(strings.Join(r.Tags, ","))
	r.CIDR = strings.TrimSpace(r.CIDR)
	r.Country = strings.TrimSpace(r.Country)
	r.Province = strings.TrimSpace(r.Province)
	r.City = strings.TrimSpace(r.City)
	switch r.Action {
	case RuleAllow, RuleDeny, RuleLimit:
	default:
		r.Action = RuleAllow
	}
	switch r.Source {
	case SourceIPv4, SourceIPv6, SourceRegion:
	default:
		r.Source = SourceIPv4
	}
	if r.Source == SourceRegion {
		r.CIDR = ""
	} else {
		r.Country, r.Province, r.City = "", "", ""
	}
	if r.Action == RuleLimit {
		if r.Rate < 1 {
			r.Rate = 60
		}
		switch r.RateUnit {
		case RateSecond, RateMinute, RateHour:
		default:
			r.RateUnit = RateMinute
		}
	} else {
		r.Rate, r.RateUnit = 0, ""
	}
}

// StoreData 是加密存储到磁盘的完整数据
type StoreData struct {
	Hint string `json:"hint"`
	// GeoMode 是区域规则的归属地查询方式: online(默认, 远程接口) / local(本地 ip2region)
	GeoMode  string         `json:"geo_mode,omitempty"`
	Keys     []KeyEntry     `json:"keys"`
	Forwards []Forward      `json:"forwards"`
	Rules    []SecurityRule `json:"rules"`
}

// normalize 把旧版单标签迁移到 Tags, 并清洗空白与重复标签
func (d *StoreData) normalize() {
	d.GeoMode = NormalizeGeoMode(d.GeoMode)
	for i := range d.Forwards {
		d.Forwards[i].NormalizeTags()
		d.Forwards[i].NormalizeListen()
		d.Forwards[i].NormalizeSecurityTag()
	}
	for i := range d.Rules {
		d.Rules[i].Normalize()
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

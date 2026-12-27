// Package security 对转发端口的入站连接执行安全规则(允许/拒绝/限频)
package security

import (
	"log"
	"net"
	"net/netip"
	"strings"

	"github.com/zngw/pff/internal/store"
)

// Decision 是一次安全规则检查的结果
type Decision struct {
	Allowed bool
	Rule    string // 命中的规则名称, 空表示默认放行
	Reason  string // 中文说明, 用于访问日志
	Geo     string // 区域规则查询到的归属地, 如 "中国 / 浙江 / 杭州"
}

// Guard 依据数据存储中的安全规则判断连接是否放行
type Guard struct {
	store *store.Store
	geo   *geoResolver
	lim   *rateLimiter
}

// NewGuard 绑定数据存储创建规则检查器
func NewGuard(s *store.Store) *Guard {
	return &Guard{
		store: s,
		geo:   newGeoResolver(geoEndpoint),
		lim:   newRateLimiter(),
	}
}

// Check 判断客户端 IP 能否建立新连接.
// ruleTag 是转发配置选择的安全规则 Tag: 留空表示不使用任何规则;
// 非空时只匹配带有该 Tag 的规则, 规则按存储顺序匹配, 命中第一条即生效.
func (g *Guard) Check(ip net.IP, ruleTag string) Decision {
	if ruleTag == "" {
		return Decision{Allowed: true, Reason: "未选择安全规则 Tag, 不使用规则"}
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return Decision{Allowed: true, Reason: "无法识别客户端 IP, 默认放行"}
	}
	addr = addr.Unmap()

	data := g.store.Snapshot()
	mode := data.GeoMode

	var (
		geoInfo   GeoInfo
		geoText   string
		geoLoaded bool
		geoErr    error
	)

	for _, r := range data.Rules {
		if !r.HasTag(ruleTag) {
			continue
		}
		switch r.Source {
		case store.SourceIPv4, store.SourceIPv6:
			if !matchCIDR(r, addr) {
				continue
			}
		case store.SourceRegion:
			if !geoLoaded {
				geoLoaded = true
				if mode == store.GeoModeLocal {
					geoInfo, geoErr = g.geo.LookupLocal(addr)
				} else {
					geoInfo, geoErr = g.geo.Lookup(addr.String())
				}
				if geoErr != nil {
					log.Printf("安全规则「%s」查询 IP %s 归属地失败: %v", r.Name, addr, geoErr)
				} else {
					geoText = formatGeo(geoInfo)
				}
			}
			if geoErr != nil || !matchRegion(r, geoInfo) {
				continue
			}
		default:
			continue
		}
		switch r.Action {
		case store.RuleDeny:
			return Decision{Allowed: false, Rule: r.Name, Reason: "命中拒绝规则「" + r.Name + "」", Geo: geoText}
		case store.RuleLimit:
			if !g.lim.allow(r.ID+"|"+addr.String(), r.RateWindow(), r.Rate) {
				return Decision{Allowed: false, Rule: r.Name, Reason: "触发限频规则「" + r.Name + "」", Geo: geoText}
			}
			return Decision{Allowed: true, Rule: r.Name, Reason: "命中限频规则「" + r.Name + "」", Geo: geoText}
		default:
			return Decision{Allowed: true, Rule: r.Name, Reason: "命中允许规则「" + r.Name + "」", Geo: geoText}
		}
	}

	// 未命中时把客户端归属地带进日志, 便于排查"为什么区域规则没生效"
	reason := "未命中 Tag「" + ruleTag + "」的任何规则, 默认放行"
	switch {
	case geoErr != nil:
		reason += "（客户端归属地查询失败）"
	case geoText != "":
		reason += "（客户端归属地: " + geoText + "）"
	}
	return Decision{Allowed: true, Reason: reason}
}

// matchCIDR 判断地址是否落在规则的网段内, 并保证 IPv4/IPv6 类型一致
func matchCIDR(r store.SecurityRule, addr netip.Addr) bool {
	p, err := netip.ParsePrefix(r.CIDR)
	if err != nil {
		return false
	}
	if r.Source == store.SourceIPv4 {
		if !addr.Is4() || !p.Addr().Is4() {
			return false
		}
		return p.Contains(addr)
	}
	if addr.Is4() || p.Addr().Is4() {
		return false
	}
	return p.Contains(addr)
}

// matchRegion 比较规则与归属地, 空白项不参与比较
func matchRegion(r store.SecurityRule, info GeoInfo) bool {
	return matchField(r.Country, info.Country) &&
		matchField(r.Province, info.Province) &&
		matchField(r.City, info.City)
}

// matchField 比较区域字段; 规则留空表示该字段不判断.
// ip2region 返回的省/市带有「省」「市」「自治区」等后缀, 而在线接口通常不带,
// 比较前统一去掉行政区划与民族后缀, 保证两种查询方式可以使用同一套规则.
func matchField(want, got string) bool {
	want = normalizeRegionName(want)
	if want == "" {
		return true
	}
	return strings.EqualFold(want, normalizeRegionName(got))
}

// normalizeRegionName 去除区域名称中的行政区划与民族后缀, 便于跨数据源比较
func normalizeRegionName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, suffix := range []string{"特别行政区", "自治区", "自治州", "自治县", "地区", "省", "市", "盟"} {
		if strings.HasSuffix(s, suffix) && len([]rune(s)) > len([]rune(suffix)) {
			s = strings.TrimSuffix(s, suffix)
			break
		}
	}
	for _, suffix := range []string{"维吾尔", "壮族", "回族", "藏族"} {
		if strings.HasSuffix(s, suffix) && len([]rune(s)) > len([]rune(suffix)) {
			s = strings.TrimSuffix(s, suffix)
			break
		}
	}
	return strings.TrimSpace(s)
}

// formatGeo 把归属地拼成便于日志阅读的文本
func formatGeo(info GeoInfo) string {
	parts := make([]string, 0, 3)
	for _, p := range []string{info.Country, info.Province, info.City} {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " / ")
}

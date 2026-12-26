// Package security 对转发端口的入站连接执行安全规则(允许/拒绝/限频)
package security

import (
	"log"
	"net"
	"net/netip"
	"strings"

	"github.com/zngw/pff/internal/store"
)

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

// Allow 判断客户端 IP 能否建立新连接, 返回是否放行以及命中的规则说明.
// 规则按存储顺序匹配, 命中第一条即生效; 没有任何规则命中时默认放行.
func (g *Guard) Allow(ip net.IP) (bool, string) {
	rules := g.store.Snapshot().Rules
	if len(rules) == 0 {
		return true, ""
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true, ""
	}
	addr = addr.Unmap()

	for _, r := range rules {
		switch r.Source {
		case store.SourceIPv4, store.SourceIPv6:
			if !matchCIDR(r, addr) {
				continue
			}
		case store.SourceRegion:
			if !g.matchRegion(r, addr) {
				continue
			}
		default:
			continue
		}
		switch r.Action {
		case store.RuleDeny:
			return false, "命中拒绝规则「" + r.Name + "」"
		case store.RuleLimit:
			if !g.lim.allow(r.ID+"|"+addr.String(), r.RateWindow(), r.Rate) {
				return false, "触发限频规则「" + r.Name + "」"
			}
			return true, "命中限频规则「" + r.Name + "」"
		default:
			return true, "命中允许规则「" + r.Name + "」"
		}
	}
	return true, ""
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

// matchRegion 通过归属地接口查询 IP 区域, 空白项不参与比较.
// 查询失败时视为不匹配(不因接口故障阻断全部流量), 并记录日志.
func (g *Guard) matchRegion(r store.SecurityRule, addr netip.Addr) bool {
	info, err := g.geo.Lookup(addr.String())
	if err != nil {
		log.Printf("安全规则「%s」查询 IP %s 归属地失败: %v", r.Name, addr, err)
		return false
	}
	return matchField(r.Country, info.Country) &&
		matchField(r.Province, info.Province) &&
		matchField(r.City, info.City)
}

// matchField 比较区域字段; 规则留空表示该字段不判断
func matchField(want, got string) bool {
	want = strings.TrimSpace(want)
	if want == "" {
		return true
	}
	return strings.EqualFold(want, strings.TrimSpace(got))
}

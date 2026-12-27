package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// 归属地查询接口, 返回 JSON 示例:
// {"city":"杭州","country":"中国","district":"","isp":"电信","msg":"成功","province":"浙江","query":"115.204.100.42","result":0}
const geoEndpoint = "https://ip.zengwu.com.cn"

// geoIdleTTL 是归属地缓存的空闲保留时长: 超过该时间没有访问的 IP 会被清理(仅内存, 重启丢失)
const geoIdleTTL = 7 * 24 * time.Hour

// geoFailTTL 是查询失败结果的缓存时长, 防止接口故障时被反复重试
const geoFailTTL = time.Minute

// geoSweepInterval 是清理空闲缓存的最小间隔
const geoSweepInterval = 10 * time.Minute

// GeoInfo 是归属地接口返回的数据
type GeoInfo struct {
	Country  string `json:"country"`
	Province string `json:"province"`
	City     string `json:"city"`
	District string `json:"district"`
	ISP      string `json:"isp"`
	Msg      string `json:"msg"`
	Query    string `json:"query"`
	Result   int    `json:"result"`
}

type geoEntry struct {
	info       GeoInfo
	err        error
	failUntil  time.Time // 仅失败结果有效
	lastAccess time.Time
}

// geoResolver 负责查询并缓存 IP 归属地
type geoResolver struct {
	endpoint string
	client   *http.Client
	now      func() time.Time
	mu       sync.Mutex
	cache    map[string]geoEntry
	swept    time.Time
	// local 是本地 ip2region 管理器, 为空时表示未启用本地判断
	local *GeoManager
}

func newGeoResolver(endpoint string) *geoResolver {
	return &geoResolver{
		endpoint: strings.TrimRight(endpoint, "/"),
		client:   &http.Client{Timeout: 5 * time.Second},
		now:      time.Now,
		cache:    make(map[string]geoEntry),
		swept:    time.Now(),
		local:    CurrentGeoManager(),
	}
}

// LookupLocal 使用本地 ip2region 数据查询归属地
func (g *geoResolver) LookupLocal(addr netip.Addr) (GeoInfo, error) {
	m := g.local
	if m == nil {
		m = CurrentGeoManager()
	}
	if m == nil {
		return GeoInfo{}, errors.New("本地 ip2region 未初始化")
	}
	return m.Lookup(addr)
}

// Lookup 查询 IP 归属地. 成功结果一直保留, 7 天无访问后清理;
// 失败结果只缓存 1 分钟, 避免接口临时故障期间反复请求.
func (g *geoResolver) Lookup(ip string) (GeoInfo, error) {
	now := g.now()

	g.mu.Lock()
	if e, ok := g.cache[ip]; ok {
		if e.err == nil {
			if now.Sub(e.lastAccess) <= geoIdleTTL {
				e.lastAccess = now
				g.cache[ip] = e
				g.mu.Unlock()
				return e.info, nil
			}
			delete(g.cache, ip) // 空闲超过 7 天, 重新查询
		} else if now.Before(e.failUntil) {
			e.lastAccess = now
			g.cache[ip] = e
			g.mu.Unlock()
			return e.info, e.err
		}
	}
	g.mu.Unlock()

	info, err := g.fetch(ip)

	g.mu.Lock()
	g.sweepLocked(now)
	if err != nil {
		g.cache[ip] = geoEntry{info: info, err: err, failUntil: now.Add(geoFailTTL), lastAccess: now}
	} else {
		g.cache[ip] = geoEntry{info: info, lastAccess: now}
	}
	g.mu.Unlock()
	return info, err
}

// sweepLocked 清理空闲超过 7 天的成功缓存与已过期的失败缓存
func (g *geoResolver) sweepLocked(now time.Time) {
	if now.Sub(g.swept) < geoSweepInterval {
		return
	}
	g.swept = now
	for k, e := range g.cache {
		if e.err == nil {
			if now.Sub(e.lastAccess) > geoIdleTTL {
				delete(g.cache, k)
			}
			continue
		}
		if now.After(e.failUntil) {
			delete(g.cache, k)
		}
	}
	// 极端情况下(短时间大量不同 IP)避免内存无限增长
	if len(g.cache) > 100000 {
		g.cache = make(map[string]geoEntry)
	}
}

func (g *geoResolver) fetch(ip string) (GeoInfo, error) {
	u := g.endpoint + "/?ip=" + url.QueryEscape(ip)
	resp, err := g.client.Get(u)
	if err != nil {
		return GeoInfo{}, fmt.Errorf("请求归属地接口失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return GeoInfo{}, fmt.Errorf("归属地接口返回状态码 %d", resp.StatusCode)
	}
	var info GeoInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info); err != nil {
		return GeoInfo{}, fmt.Errorf("解析归属地接口返回失败: %w", err)
	}
	if info.Result != 0 {
		msg := info.Msg
		if msg == "" {
			msg = "未知错误"
		}
		return info, errors.New("归属地查询失败: " + msg)
	}
	// 接口在 ip 参数缺失或非法时会回退为请求者自己的 IP 且 result 仍为 0,
	// 通过回显的 query 校验, 避免把服务器所在位置当成客户端归属地
	if q := strings.TrimSpace(info.Query); q != "" && !sameIP(q, ip) {
		return info, fmt.Errorf("归属地接口返回的 IP 与请求不一致: 请求 %s, 返回 %s", ip, q)
	}
	if info.Country == "" && info.Province == "" && info.City == "" {
		return info, errors.New("归属地查询结果为空")
	}
	return info, nil
}

// sameIP 比较两个 IP 文本是否指向同一地址, 兼容 IPv6 的不同写法
func sameIP(a, b string) bool {
	aa, errA := netip.ParseAddr(strings.TrimSpace(a))
	bb, errB := netip.ParseAddr(strings.TrimSpace(b))
	if errA == nil && errB == nil {
		return aa.Unmap() == bb.Unmap()
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// 归属地查询接口, 返回 JSON 示例:
// {"city":"杭州","country":"中国","district":"","isp":"电信","msg":"成功","province":"浙江","query":"115.204.100.42","result":0}
const geoEndpoint = "https://ip.zengwu.com.cn"

// geoCacheTTL 是归属地查询结果的缓存时长, 避免每条连接都请求外部接口
const geoCacheTTL = 6 * time.Hour

// geoFailTTL 是查询失败结果的缓存时长, 防止接口故障时被反复重试
const geoFailTTL = time.Minute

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
	info   GeoInfo
	err    error
	expire time.Time
}

// geoResolver 负责查询并缓存 IP 归属地
type geoResolver struct {
	endpoint string
	client   *http.Client
	mu       sync.Mutex
	cache    map[string]geoEntry
}

func newGeoResolver(endpoint string) *geoResolver {
	return &geoResolver{
		endpoint: strings.TrimRight(endpoint, "/"),
		client:   &http.Client{Timeout: 5 * time.Second},
		cache:    make(map[string]geoEntry),
	}
}

// Lookup 查询 IP 归属地, 成功结果缓存 6 小时, 失败结果缓存 1 分钟
func (g *geoResolver) Lookup(ip string) (GeoInfo, error) {
	now := time.Now()
	g.mu.Lock()
	if e, ok := g.cache[ip]; ok && now.Before(e.expire) {
		g.mu.Unlock()
		return e.info, e.err
	}
	g.mu.Unlock()

	info, err := g.fetch(ip)
	ttl := geoCacheTTL
	if err != nil {
		ttl = geoFailTTL
	}

	g.mu.Lock()
	if len(g.cache) > 10000 {
		g.cache = make(map[string]geoEntry)
	}
	g.cache[ip] = geoEntry{info: info, err: err, expire: now.Add(ttl)}
	g.mu.Unlock()

	return info, err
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
	if info.Country == "" && info.Province == "" && info.City == "" {
		return info, errors.New("归属地查询结果为空")
	}
	return info, nil
}

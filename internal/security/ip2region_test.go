package security

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zngw/pff/internal/store"
)

func TestParseRegion(t *testing.T) {
	cases := []struct {
		region   string
		country  string
		province string
		city     string
		wantErr  bool
	}{
		{"中国|广东省|深圳市|电信|CN", "中国", "广东省", "深圳市", false},
		{"Australia|Queensland|Brisbane|0|AU", "Australia", "Queensland", "Brisbane", false},
		{"中国|0|0|0|CN", "中国", "", "", false},
		{"0|0|0|0|0", "", "", "", true},
		{"", "", "", "", true},
	}
	for _, c := range cases {
		info, err := parseRegion(c.region)
		if c.wantErr {
			if err == nil {
				t.Fatalf("%q 应解析失败, got %+v", c.region, info)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q 解析失败: %v", c.region, err)
		}
		if info.Country != c.country || info.Province != c.province || info.City != c.city {
			t.Fatalf("%q 解析结果 = %+v", c.region, info)
		}
	}
}

// TestNormalizeRegionName ip2region 与在线接口的省/市后缀不同, 比较时应视为相同
func TestNormalizeRegionName(t *testing.T) {
	pairs := [][2]string{
		{"浙江省", "浙江"},
		{"杭州市", "杭州"},
		{"广西壮族自治区", "广西"},
		{"内蒙古自治区", "内蒙古"},
		{"宁夏回族自治区", "宁夏"},
		{"香港特别行政区", "香港"},
		{"新疆维吾尔自治区", "新疆"},
	}
	for _, p := range pairs {
		if got := normalizeRegionName(p[0]); got != p[1] {
			t.Fatalf("normalizeRegionName(%q) = %q, want %q", p[0], got, p[1])
		}
	}

	if !matchField("浙江", "浙江省") || !matchField("杭州", "杭州市") || !matchField("新疆", "新疆维吾尔自治区") {
		t.Fatal("带行政区划后缀的区域名称应能匹配")
	}
	if matchField("广东", "广西壮族自治区") {
		t.Fatal("不同省份不应匹配")
	}
	if !matchField("", "任意") {
		t.Fatal("规则留空表示不判断")
	}
}

// fakeRegionSearcher 用于测试本地 ip2region 查询路径, 不依赖真实 xdb 文件
type fakeRegionSearcher struct {
	region string
	err    error
}

func (f fakeRegionSearcher) Search(any) (string, error) { return f.region, f.err }
func (f fakeRegionSearcher) Close()                     {}

// TestGuardLocalRegionMode 选择本地判断时应使用 ip2region 结果匹配区域规则
func TestGuardLocalRegionMode(t *testing.T) {
	st := newTestStore(t)
	st.SetGeoMode(store.GeoModeLocal)
	st.UpsertRule(store.SecurityRule{
		Name: "仅浙江", Action: store.RuleDeny, Source: store.SourceRegion,
		Country: "中国", Province: "浙江", Tags: []string{"t"},
	})
	g := NewGuard(st)
	m := newGeoManager(t.TempDir())
	m.svc = fakeRegionSearcher{region: "中国|浙江省|杭州市|电信|CN"}
	m.tried = true
	g.geo.local = m

	d := g.Check(net.ParseIP("1.2.3.4"), "t")
	if d.Allowed {
		t.Fatalf("本地判断命中浙江规则时应拒绝, reason=%q", d.Reason)
	}
	if d.Geo != "中国 / 浙江省 / 杭州市" {
		t.Fatalf("访问日志归属地 = %q", d.Geo)
	}

	m.svc = fakeRegionSearcher{region: "中国|广东省|深圳市|电信|CN"}
	if d := g.Check(net.ParseIP("5.6.7.8"), "t"); !d.Allowed {
		t.Fatalf("广东 IP 不应命中浙江规则, reason=%q", d.Reason)
	}
}

// TestGuardLocalRegionNotReady 本地数据未就绪时区域规则不命中(默认放行)
func TestGuardLocalRegionNotReady(t *testing.T) {
	st := newTestStore(t)
	st.SetGeoMode(store.GeoModeLocal)
	st.UpsertRule(store.SecurityRule{
		Name: "仅浙江", Action: store.RuleDeny, Source: store.SourceRegion, Province: "浙江", Tags: []string{"t"},
	})
	g := NewGuard(st)
	g.geo.local = newGeoManager(t.TempDir()) // 没有数据文件

	d := g.Check(net.ParseIP("1.2.3.4"), "t")
	if !d.Allowed {
		t.Fatalf("本地数据未就绪时不应阻断连接, reason=%q", d.Reason)
	}
	if !strings.Contains(d.Reason, "归属地查询失败") {
		t.Fatalf("未命中时应说明查询失败, reason=%q", d.Reason)
	}
}

// newTestFileServer 提供固定内容的 v4/v6 数据文件
func newTestFileServer(t *testing.T, v4, v6 []byte, gets *int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch r.URL.Path {
		case "/v4":
			body = v4
		case "/v6":
			body = v6
		default:
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet && r.Header.Get("Range") == "" {
			atomic.AddInt32(gets, 1) // 只统计完整下载, 探测请求带 Range
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Content-Type", "application/octet-stream")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestSyncFilesDownloadsAndComparesSize 首次下载, 大小一致不重复下载, 大小变化后重新下载
func TestSyncFilesDownloadsAndComparesSize(t *testing.T) {
	var gets int32
	newServer := func(v4 string) *httptest.Server {
		return newTestFileServer(t, []byte(v4), []byte("v6-data-long"), &gets)
	}

	srv := newServer("v4-data")
	m := newGeoManager(t.TempDir())
	m.v4URL = srv.URL + "/v4"
	m.v6URL = srv.URL + "/v6"
	m.v4Mirrors = nil // 测试不访问真实镜像
	m.v6Mirrors = nil
	m.client = srv.Client()
	m.verifyFile = func(string) error { return nil } // 测试内容不是真实 xdb

	changed, err := m.syncFiles(context.Background(), false)
	if err != nil {
		t.Fatalf("首次同步失败: %v", err)
	}
	if !changed {
		t.Fatal("本地文件缺失时应下载")
	}
	for path, want := range map[string]string{
		m.v4Path(): "v4-data",
		m.v6Path(): "v6-data-long",
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", path, err)
		}
		if string(got) != want {
			t.Fatalf("%s 内容 = %q, want %q", path, got, want)
		}
	}

	atomic.StoreInt32(&gets, 0)
	changed, err = m.syncFiles(context.Background(), false)
	if err != nil {
		t.Fatalf("二次同步失败: %v", err)
	}
	if changed {
		t.Fatal("远端大小未变化时不应重新下载")
	}
	if got := atomic.LoadInt32(&gets); got != 0 {
		t.Fatalf("大小一致时不应发起下载请求, GET 次数 = %d", got)
	}

	// 远端 v4 大小变化后应重新下载
	srv2 := newServer("v4-data-changed")
	m.v4URL = srv2.URL + "/v4"
	m.v6URL = srv2.URL + "/v6"
	changed, err = m.syncFiles(context.Background(), false)
	if err != nil {
		t.Fatalf("大小变化后同步失败: %v", err)
	}
	if !changed {
		t.Fatal("远端大小变化时应重新下载")
	}
	got, _ := os.ReadFile(m.v4Path())
	if string(got) != "v4-data-changed" {
		t.Fatalf("v4 数据未更新: %q", got)
	}
}

// TestRemoteSizeFallsBackToRange HEAD 不可用时通过 Range 响应获取文件大小
func TestRemoteSizeFallsBackToRange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Range") != "bytes=0-0" {
			t.Errorf("Range = %q", r.Header.Get("Range"))
		}
		w.Header().Set("Content-Range", "bytes 0-0/37283723")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("x"))
	}))
	defer srv.Close()

	size, err := remoteSize(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("获取远端大小失败: %v", err)
	}
	if size != 37283723 {
		t.Fatalf("远端大小 = %d", size)
	}
}

func TestParseContentRangeTotal(t *testing.T) {
	if got := parseContentRangeTotal("bytes 0-0/12345"); got != 12345 {
		t.Fatalf("parseContentRangeTotal = %d", got)
	}
	if got := parseContentRangeTotal("bytes 0-0/*"); got != 0 {
		t.Fatalf("未知大小应为 0, got %d", got)
	}
}

// TestDownloadFallsBackToMirror 主地址不可用(或过慢)时改用镜像下载
func TestDownloadFallsBackToMirror(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer bad.Close()

	var gets int32
	good := newTestFileServer(t, []byte("v4-data"), []byte("v6-data-long"), &gets)

	m := newGeoManager(t.TempDir())
	m.v4URL = bad.URL + "/v4"
	m.v6URL = bad.URL + "/v6"
	m.v4Mirrors = []string{good.URL + "/v4"}
	m.v6Mirrors = []string{good.URL + "/v6"}
	m.client = &http.Client{}
	m.verifyFile = func(string) error { return nil }

	changed, err := m.syncFiles(context.Background(), false)
	if err != nil {
		t.Fatalf("通过镜像同步失败: %v", err)
	}
	if !changed {
		t.Fatal("主地址失败时应通过镜像下载")
	}
	for path, want := range map[string]string{
		m.v4Path(): "v4-data",
		m.v6Path(): "v6-data-long",
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", path, err)
		}
		if string(got) != want {
			t.Fatalf("%s 内容 = %q, want %q", path, got, want)
		}
	}
}

// TestGeoManagerLookup 本地查询返回解析后的归属地
func TestGeoManagerLookup(t *testing.T) {
	m := newGeoManager(t.TempDir())
	m.svc = fakeRegionSearcher{region: "中国|0|0|0|CN"}
	m.tried = true
	info, err := m.Lookup(netip.MustParseAddr("1.2.3.4"))
	if err != nil {
		t.Fatalf("查询失败: %v", err)
	}
	if info.Country != "中国" {
		t.Fatalf("归属地 = %+v", info)
	}
}

// TestGeoCandidateOrder 下载顺序必须是 ghpro -> GitHub 原始地址 -> ghproxy.net
func TestGeoCandidateOrder(t *testing.T) {
	for name, urls := range map[string][]string{
		"IPv4": geoURLs(ip2regionV4URL, ip2regionV4Mirrors),
		"IPv6": geoURLs(ip2regionV6URL, ip2regionV6Mirrors),
	} {
		if len(urls) != 3 {
			t.Fatalf("%s 候选地址数量 = %d, want 3: %v", name, len(urls), urls)
		}
		if !strings.HasPrefix(urls[0], "https://ghpro.zngw.cc/") {
			t.Fatalf("%s 首选地址不是 ghpro: %s", name, urls[0])
		}
		if !strings.HasPrefix(urls[1], "https://raw.githubusercontent.com/") {
			t.Fatalf("%s 第二地址不是 GitHub 原始地址: %s", name, urls[1])
		}
		if urls[2] != "https://ghproxy.net/"+urls[1] {
			t.Fatalf("%s 兜底地址不是 ghproxy.net: %s", name, urls[2])
		}
	}
}

// TestSpeedTooLow 宽限期内不判定, 超过宽限期后按平均速度判定
func TestSpeedTooLow(t *testing.T) {
	if speedTooLow(0, ip2regionSpeedGrace/2) {
		t.Fatal("宽限期内不应判定为过慢")
	}
	slow := int64(1 << 10) // 1KB/s
	if !speedTooLow(slow*int64(ip2regionSpeedGrace/time.Second), ip2regionSpeedGrace) {
		t.Fatal("低于最低速度应判定为过慢")
	}
	fast := ip2regionMinSpeed * 2
	if speedTooLow(fast*int64(ip2regionSpeedGrace/time.Second), ip2regionSpeedGrace) {
		t.Fatal("高于最低速度不应判定为过慢")
	}
}

// TestDownloadAbortsWhenTooSlow 数据一直有但速度极低时中止, 以便回退到下一个地址
func TestDownloadAbortsWhenTooSlow(t *testing.T) {
	oldGrace, oldMin, oldCheck := ip2regionSpeedGrace, ip2regionMinSpeed, ip2regionSpeedCheck
	ip2regionSpeedGrace, ip2regionMinSpeed, ip2regionSpeedCheck = 100*time.Millisecond, 1<<20, 20*time.Millisecond
	defer func() {
		ip2regionSpeedGrace, ip2regionMinSpeed, ip2regionSpeedCheck = oldGrace, oldMin, oldCheck
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 200; i++ {
			select {
			case <-r.Context().Done():
				return
			default:
			}
			if _, err := w.Write(make([]byte, 1024)); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(20 * time.Millisecond)
		}
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "v4.xdb")
	start := time.Now()
	_, err := downloadFile(context.Background(), srv.Client(), srv.URL, dst, nil)
	if err == nil {
		t.Fatal("速度过低时应中止下载")
	}
	if !strings.Contains(err.Error(), "下载速度过低") {
		t.Fatalf("错误信息 = %v, 应说明速度过低", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("中止耗时 %s, 太慢", took)
	}
	if _, statErr := os.Stat(dst); statErr == nil {
		t.Fatal("中止后不应留下目标文件")
	}
}

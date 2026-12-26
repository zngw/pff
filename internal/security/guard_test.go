package security

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zngw/pff/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestGuardNoRulesAllows(t *testing.T) {
	g := NewGuard(newTestStore(t))
	if d := g.Check(net.ParseIP("1.2.3.4"), ""); !d.Allowed {
		t.Fatal("未选择 Tag 时应放行")
	}
	if d := g.Check(net.ParseIP("1.2.3.4"), "web"); !d.Allowed {
		t.Fatal("没有规则时应默认放行")
	}
}

// TestGuardTagScoping 只有转发选中的 Tag 对应的规则才会生效, 留空不启用任何规则
func TestGuardTagScoping(t *testing.T) {
	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{
		Name: "拒绝全部", Action: store.RuleDeny, Source: store.SourceIPv4,
		CIDR: "0.0.0.0/0", Tags: []string{"web", "prod"},
	})
	g := NewGuard(st)

	if d := g.Check(net.ParseIP("1.2.3.4"), ""); !d.Allowed {
		t.Fatal("转发未选择 Tag 时不应使用规则")
	}
	if d := g.Check(net.ParseIP("1.2.3.4"), "web"); d.Allowed {
		t.Fatal("带 web Tag 的规则应生效")
	}
	if d := g.Check(net.ParseIP("1.2.3.4"), "prod"); d.Allowed {
		t.Fatal("带 prod Tag 的规则应生效")
	}
	if d := g.Check(net.ParseIP("1.2.3.4"), "db"); !d.Allowed {
		t.Fatal("未匹配 Tag 的规则不应生效")
	}
}

func TestGuardIPRules(t *testing.T) {
	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{Name: "拒绝内网", Action: store.RuleDeny, Source: store.SourceIPv4, CIDR: "10.0.0.0/8", Tags: []string{"t"}})
	st.UpsertRule(store.SecurityRule{Name: "放行全部", Action: store.RuleAllow, Source: store.SourceIPv4, CIDR: "0.0.0.0/0", Tags: []string{"t"}})
	g := NewGuard(st)

	if d := g.Check(net.ParseIP("10.1.2.3"), "t"); d.Allowed {
		t.Fatalf("10.1.2.3 应被拒绝, reason=%q", d.Reason)
	}
	if d := g.Check(net.ParseIP("192.168.1.1"), "t"); !d.Allowed {
		t.Fatalf("192.168.1.1 应放行, reason=%q", d.Reason)
	}
}

func TestGuardIPv6Rules(t *testing.T) {
	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{
		Name: "拒绝测试段", Action: store.RuleDeny, Source: store.SourceIPv6,
		CIDR: "2001:0DB8:1428:57ab::/128", Tags: []string{"t"},
	})
	g := NewGuard(st)

	if d := g.Check(net.ParseIP("2001:0DB8:1428:57ab::"), "t"); d.Allowed {
		t.Fatal("精确匹配的 IPv6 地址应被拒绝")
	}
	if d := g.Check(net.ParseIP("2001:db8:1428:57ac::"), "t"); !d.Allowed {
		t.Fatal("同段其他 IPv6 地址不应命中 /128 规则")
	}
	// IPv4 连接不能被 IPv6 规则命中
	if d := g.Check(net.ParseIP("127.0.0.1"), "t"); !d.Allowed {
		t.Fatal("IPv4 地址不应命中 IPv6 规则")
	}
}

func TestGuardRegionMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Query().Get("ip") {
		case "1.2.3.4":
			_, _ = io.WriteString(w, `{"country":"中国","province":"浙江","city":"杭州","result":0}`)
		case "5.6.7.8":
			_, _ = io.WriteString(w, `{"country":"中国","province":"广东","city":"深圳","result":0}`)
		default:
			_, _ = io.WriteString(w, `{"country":"美国","province":"California","city":"Mountain View","result":0}`)
		}
	}))
	defer srv.Close()

	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{
		Name: "仅浙江", Action: store.RuleDeny, Source: store.SourceRegion,
		Country: "中国", Province: "浙江", Tags: []string{"t"},
	})
	g := NewGuard(st)
	g.geo = newGeoResolver(srv.URL)

	d := g.Check(net.ParseIP("1.2.3.4"), "t")
	if d.Allowed {
		t.Fatal("中国浙江的 IP 应被拒绝")
	}
	if d.Geo != "中国 / 浙江 / 杭州" {
		t.Fatalf("访问日志归属地 = %q", d.Geo)
	}
	if d := g.Check(net.ParseIP("5.6.7.8"), "t"); !d.Allowed {
		t.Fatal("中国广东的 IP 不应命中浙江规则")
	}
	if d := g.Check(net.ParseIP("8.8.8.8"), "t"); !d.Allowed {
		t.Fatal("美国 IP 不应命中中国浙江规则")
	} else if !strings.Contains(d.Reason, "客户端归属地: 美国") {
		t.Fatalf("未命中区域规则时应记录客户端归属地, reason=%q", d.Reason)
	}
}

func TestGuardRegionCityFilter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Query().Get("ip") {
		case "1.2.3.4":
			_, _ = io.WriteString(w, `{"country":"中国","province":"浙江","city":"杭州","result":0}`)
		default:
			_, _ = io.WriteString(w, `{"country":"中国","province":"浙江","city":"宁波","result":0}`)
		}
	}))
	defer srv.Close()

	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{Name: "仅杭州", Action: store.RuleDeny, Source: store.SourceRegion, City: "杭州", Tags: []string{"t"}})
	g := NewGuard(st)
	g.geo = newGeoResolver(srv.URL)

	if d := g.Check(net.ParseIP("1.2.3.4"), "t"); d.Allowed {
		t.Fatal("杭州 IP 应命中城市规则")
	}
	if d := g.Check(net.ParseIP("5.6.7.8"), "t"); !d.Allowed {
		t.Fatal("宁波 IP 不应命中杭州规则")
	}
}

// TestGuardRegionLookupFailure 归属地接口异常时区域规则不命中(不影响其他规则)
func TestGuardRegionLookupFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"result":1,"msg":"查询失败"}`)
	}))
	defer srv.Close()

	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{Name: "仅浙江", Action: store.RuleDeny, Source: store.SourceRegion, Province: "浙江", Tags: []string{"t"}})
	g := NewGuard(st)
	g.geo = newGeoResolver(srv.URL)

	if d := g.Check(net.ParseIP("1.2.3.4"), "t"); !d.Allowed {
		t.Fatal("归属地查询失败时不应阻断连接")
	} else if !strings.Contains(d.Reason, "归属地查询失败") {
		t.Fatalf("未命中时应说明归属地查询失败, reason=%q", d.Reason)
	}
}

func TestGuardRateLimit(t *testing.T) {
	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{
		Name: "限频", Action: store.RuleLimit, Source: store.SourceIPv4,
		CIDR: "0.0.0.0/0", Rate: 2, RateUnit: store.RateMinute, Tags: []string{"t"},
	})
	g := NewGuard(st)
	now := time.Now()
	g.lim.now = func() time.Time { return now }

	ip := net.ParseIP("1.2.3.4")
	for i := 0; i < 2; i++ {
		if d := g.Check(ip, "t"); !d.Allowed {
			t.Fatalf("第 %d 次连接应放行, reason=%q", i+1, d.Reason)
		}
	}
	if d := g.Check(ip, "t"); d.Allowed {
		t.Fatal("第 3 次连接应被限频拒绝")
	}
	// 其他 IP 独立计数
	if d := g.Check(net.ParseIP("5.6.7.8"), "t"); !d.Allowed {
		t.Fatal("其他 IP 不应受该 IP 的限频影响")
	}

	// 窗口过后应恢复
	now = now.Add(61 * time.Second)
	if d := g.Check(ip, "t"); !d.Allowed {
		t.Fatal("限频窗口过后应重新放行")
	}
}

// TestGeoLookupSendsClientIP 查询归属地时必须通过 ?ip= 传入客户端 IP, 否则接口会返回请求者自己的 IP
func TestGeoLookupSendsClientIP(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query().Get("ip")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"country":"中国","province":"浙江","city":"杭州","query":"`+got+`","result":0}`)
	}))
	defer srv.Close()

	g := newGeoResolver(srv.URL)
	for _, ip := range []string{"115.204.100.42", "2400:3200::1"} {
		info, err := g.Lookup(ip)
		if err != nil {
			t.Fatalf("查询 %s 失败: %v", ip, err)
		}
		if got != ip {
			t.Fatalf("请求参数 ip = %q, want %q", got, ip)
		}
		if info.City != "杭州" {
			t.Fatalf("城市 = %q, want 杭州", info.City)
		}
	}
}

// TestGeoRejectsRequesterFallback 接口未按 ip 查询时会静默返回请求者 IP, 必须视为查询失败
func TestGeoRejectsRequesterFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 模拟参数丢失/非法时接口返回服务器自己所在的 IP
		_, _ = io.WriteString(w, `{"country":"中国","province":"浙江","city":"杭州","query":"203.0.113.9","result":0}`)
	}))
	defer srv.Close()

	g := newGeoResolver(srv.URL)
	if info, err := g.Lookup("115.204.100.42"); err == nil {
		t.Fatalf("返回 IP 与请求不一致时应视为失败, 却返回 %+v", info)
	}
}

// TestSameIP IPv6 不同写法应视为同一地址
func TestSameIP(t *testing.T) {
	if !sameIP("2400:3200::1", "2400:3200:0000:0000:0000:0000:0000:0001") {
		t.Fatal("IPv6 不同写法应相等")
	}
	if !sameIP("1.2.3.4", "::ffff:1.2.3.4") {
		t.Fatal("IPv4 映射地址应视为同一地址")
	}
	if sameIP("1.2.3.4", "1.2.3.5") {
		t.Fatal("不同 IP 不应相等")
	}
}

func TestGeoResolverCaches(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = io.WriteString(w, `{"country":"中国","province":"浙江","city":"杭州","query":"1.2.3.4","result":0}`)
	}))
	defer srv.Close()

	g := newGeoResolver(srv.URL)
	for i := 0; i < 3; i++ {
		info, err := g.Lookup("1.2.3.4")
		if err != nil {
			t.Fatalf("查询失败: %v", err)
		}
		if info.Province != "浙江" {
			t.Fatalf("省份 = %q, want 浙江", info.Province)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("归属地接口应只被请求 1 次, got %d", got)
	}
}

// TestGeoResolverIdleEviction 7 天无访问的缓存应被清理, 有访问则持续保留
func TestGeoResolverIdleEviction(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = io.WriteString(w, `{"country":"中国","province":"浙江","city":"杭州","result":0}`)
	}))
	defer srv.Close()

	g := newGeoResolver(srv.URL)
	now := time.Now()
	g.now = func() time.Time { return now }
	g.swept = now

	if _, err := g.Lookup("1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	// 6 天时仍访问: 续期
	now = now.Add(6 * 24 * time.Hour)
	if _, err := g.Lookup("1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("有效期内应命中缓存, 请求次数 = %d", got)
	}

	// 再次超过 7 天无访问: 应重新查询
	now = now.Add(8 * 24 * time.Hour)
	if _, err := g.Lookup("1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("空闲超过 7 天应重新查询, 请求次数 = %d", got)
	}
}

package security

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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

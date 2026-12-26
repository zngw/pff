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
	if ok, _ := g.Allow(net.ParseIP("1.2.3.4")); !ok {
		t.Fatal("没有规则时应默认放行")
	}
}

func TestGuardIPRules(t *testing.T) {
	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{Name: "拒绝内网", Action: store.RuleDeny, Source: store.SourceIPv4, CIDR: "10.0.0.0/8"})
	st.UpsertRule(store.SecurityRule{Name: "放行全部", Action: store.RuleAllow, Source: store.SourceIPv4, CIDR: "0.0.0.0/0"})
	g := NewGuard(st)

	if ok, reason := g.Allow(net.ParseIP("10.1.2.3")); ok {
		t.Fatalf("10.1.2.3 应被拒绝, reason=%q", reason)
	}
	if ok, reason := g.Allow(net.ParseIP("192.168.1.1")); !ok {
		t.Fatalf("192.168.1.1 应放行, reason=%q", reason)
	}
}

func TestGuardIPv6Rules(t *testing.T) {
	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{Name: "拒绝测试段", Action: store.RuleDeny, Source: store.SourceIPv6, CIDR: "2001:0DB8:1428:57ab::/128"})
	g := NewGuard(st)

	if ok, _ := g.Allow(net.ParseIP("2001:0DB8:1428:57ab::")); ok {
		t.Fatal("精确匹配的 IPv6 地址应被拒绝")
	}
	if ok, _ := g.Allow(net.ParseIP("2001:db8:1428:57ac::")); !ok {
		t.Fatal("同段其他 IPv6 地址不应命中 /128 规则")
	}
	// IPv4 连接不能被 IPv6 规则命中
	if ok, _ := g.Allow(net.ParseIP("127.0.0.1")); !ok {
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
	st.UpsertRule(store.SecurityRule{Name: "仅浙江", Action: store.RuleDeny, Source: store.SourceRegion, Country: "中国", Province: "浙江"})
	g := NewGuard(st)
	g.geo = newGeoResolver(srv.URL)

	if ok, _ := g.Allow(net.ParseIP("1.2.3.4")); ok {
		t.Fatal("中国浙江的 IP 应被拒绝")
	}
	if ok, _ := g.Allow(net.ParseIP("5.6.7.8")); !ok {
		t.Fatal("中国广东的 IP 不应命中浙江规则")
	}
	if ok, _ := g.Allow(net.ParseIP("8.8.8.8")); !ok {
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
	st.UpsertRule(store.SecurityRule{Name: "仅杭州", Action: store.RuleDeny, Source: store.SourceRegion, City: "杭州"})
	g := NewGuard(st)
	g.geo = newGeoResolver(srv.URL)

	if ok, _ := g.Allow(net.ParseIP("1.2.3.4")); ok {
		t.Fatal("杭州 IP 应命中城市规则")
	}
	if ok, _ := g.Allow(net.ParseIP("5.6.7.8")); !ok {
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
	st.UpsertRule(store.SecurityRule{Name: "仅浙江", Action: store.RuleDeny, Source: store.SourceRegion, Province: "浙江"})
	g := NewGuard(st)
	g.geo = newGeoResolver(srv.URL)

	if ok, _ := g.Allow(net.ParseIP("1.2.3.4")); !ok {
		t.Fatal("归属地查询失败时不应阻断连接")
	}
}

func TestGuardRateLimit(t *testing.T) {
	st := newTestStore(t)
	st.UpsertRule(store.SecurityRule{
		Name: "限频", Action: store.RuleLimit, Source: store.SourceIPv4,
		CIDR: "0.0.0.0/0", Rate: 2, RateUnit: store.RateMinute,
	})
	g := NewGuard(st)
	now := time.Now()
	g.lim.now = func() time.Time { return now }

	ip := net.ParseIP("1.2.3.4")
	for i := 0; i < 2; i++ {
		if ok, reason := g.Allow(ip); !ok {
			t.Fatalf("第 %d 次连接应放行, reason=%q", i+1, reason)
		}
	}
	if ok, _ := g.Allow(ip); ok {
		t.Fatal("第 3 次连接应被限频拒绝")
	}
	// 其他 IP 独立计数
	if ok, _ := g.Allow(net.ParseIP("5.6.7.8")); !ok {
		t.Fatal("其他 IP 不应受该 IP 的限频影响")
	}

	// 窗口过后应恢复
	now = now.Add(61 * time.Second)
	if ok, _ := g.Allow(ip); !ok {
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

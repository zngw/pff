package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zngw/pff/internal/store"
)

func securityFormRequest(values map[string]string) *http.Request {
	form := url.Values{}
	for k, v := range values {
		form.Set(k, v)
	}
	req := httptest.NewRequest(http.MethodPost, "/security/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

// TestParseSecurityRuleFormCIDR 网段校验与规范化
func TestParseSecurityRuleFormCIDR(t *testing.T) {
	cases := []struct {
		name       string
		source     string
		cidr       string
		wantCIDR   string
		wantErrSub string
	}{
		{"IPv4 全网", store.SourceIPv4, "0.0.0.0/0", "0.0.0.0/0", ""},
		{"IPv4 单 IP", store.SourceIPv4, "10.1.2.3", "10.1.2.3/32", ""},
		{"IPv6 单 IP", store.SourceIPv6, "2001:0DB8:1428:57ab::", "2001:db8:1428:57ab::/128", ""},
		{"IPv6 规则填 IPv4", store.SourceIPv6, "1.2.3.4", "", "IPv6"},
		{"IPv4 规则填 IPv6", store.SourceIPv4, "::1", "", "IPv4"},
		{"非法网段", store.SourceIPv4, "1.2.3.4/33", "", "格式"},
	}
	for _, c := range cases {
		rule, errMsg := parseSecurityRuleForm(securityFormRequest(map[string]string{
			"name": c.name, "action": store.RuleDeny, "source": c.source, "cidr": c.cidr,
		}))
		if c.wantErrSub != "" {
			if !strings.Contains(errMsg, c.wantErrSub) {
				t.Fatalf("%s: 期望错误包含 %q, got %q", c.name, c.wantErrSub, errMsg)
			}
			continue
		}
		if errMsg != "" {
			t.Fatalf("%s: 解析失败: %s", c.name, errMsg)
		}
		if rule.CIDR != c.wantCIDR {
			t.Fatalf("%s: CIDR = %q, want %q", c.name, rule.CIDR, c.wantCIDR)
		}
	}
}

// TestParseSecurityRuleFormRegion 区域规则至少要填一项
func TestParseSecurityRuleFormRegion(t *testing.T) {
	if _, errMsg := parseSecurityRuleForm(securityFormRequest(map[string]string{
		"name": "空区域", "action": store.RuleDeny, "source": store.SourceRegion,
	})); errMsg == "" {
		t.Fatal("没有任何区域字段时应报错")
	}

	rule, errMsg := parseSecurityRuleForm(securityFormRequest(map[string]string{
		"name": "中国浙江", "action": store.RuleDeny, "source": store.SourceRegion,
		"country": " 中国 ", "province": "浙江",
	}))
	if errMsg != "" {
		t.Fatalf("区域规则解析失败: %s", errMsg)
	}
	if rule.Country != "中国" || rule.Province != "浙江" || rule.City != "" {
		t.Fatalf("区域字段不正确: %+v", rule)
	}
}

// TestParseSecurityRuleFormRate 限频规则必须填写次数与单位
func TestParseSecurityRuleFormRate(t *testing.T) {
	base := map[string]string{
		"name": "限频", "action": store.RuleLimit, "source": store.SourceIPv4, "cidr": "0.0.0.0/0",
	}
	if _, errMsg := parseSecurityRuleForm(securityFormRequest(base)); errMsg == "" {
		t.Fatal("缺少频率时应报错")
	}

	withRate := map[string]string{
		"name": "限频", "action": store.RuleLimit, "source": store.SourceIPv4, "cidr": "0.0.0.0/0",
		"rate": "10", "rate_unit": store.RateSecond,
	}
	rule, errMsg := parseSecurityRuleForm(securityFormRequest(withRate))
	if errMsg != "" {
		t.Fatalf("限频规则解析失败: %s", errMsg)
	}
	if rule.Rate != 10 || rule.RateUnit != store.RateSecond {
		t.Fatalf("频率字段不正确: %+v", rule)
	}

	withRate["rate_unit"] = "day"
	if _, errMsg := parseSecurityRuleForm(securityFormRequest(withRate)); errMsg == "" {
		t.Fatal("非法频率单位应报错")
	}
}

// TestSecurityRuleEditSave 编辑已有规则应覆盖保存(动作可从允许改为拒绝)
func TestSecurityRuleEditSave(t *testing.T) {
	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	st.UpsertRule(store.SecurityRule{
		ID: "r1", Name: "规则", Action: store.RuleAllow, Source: store.SourceIPv4,
		CIDR: "0.0.0.0/0", Tags: []string{"web"},
	})
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	app.setStore(st)

	// 编辑页不应把 Rate=0 渲染成 value="0", 否则会被 number 的 min=1 校验拦住导致无法提交
	rec := httptest.NewRecorder()
	app.handleSecurity(rec, httptest.NewRequest(http.MethodGet, "/security?edit=r1", nil))
	body := rec.Body.String()
	if strings.Contains(body, `name="rate" type="number" min="1" max="1000000" value="0"`) {
		t.Fatal("编辑页不应渲染非法的限频值 0")
	}
	if !strings.Contains(body, `value="规则"`) {
		t.Fatal("编辑页未回显规则名称")
	}

	rec = httptest.NewRecorder()
	app.handleSecuritySave(rec, securityFormRequest(map[string]string{
		"id": "r1", "name": "规则", "action": store.RuleDeny,
		"source": store.SourceIPv4, "cidr": "0.0.0.0/0", "tag": "web",
	}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("保存后应重定向, got %d", rec.Code)
	}
	rules := st.Snapshot().Rules
	if len(rules) != 1 {
		t.Fatalf("编辑不应新增规则, 当前 %d 条", len(rules))
	}
	if rules[0].Action != store.RuleDeny {
		t.Fatalf("动作应改为拒绝, got %q", rules[0].Action)
	}
	if len(rules[0].Tags) != 1 || rules[0].Tags[0] != "web" {
		t.Fatalf("Tag 应保留, got %v", rules[0].Tags)
	}
}

// TestSecurityGeoModeSave 归属地查询方式可选网络获取或本地 ip2region, 并持久化
func TestSecurityGeoModeSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.dat")
	st, err := store.CreateStore(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	app.setStore(st)

	// 默认是在线查询
	if got := store.NormalizeGeoMode(st.Snapshot().GeoMode); got != store.GeoModeOnline {
		t.Fatalf("默认查询方式 = %q", got)
	}

	rec := httptest.NewRecorder()
	app.handleSecurityGeoSave(rec, securityFormRequest(map[string]string{"geo_mode": store.GeoModeLocal}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("保存后应重定向, got %d", rec.Code)
	}
	if got := st.Snapshot().GeoMode; got != store.GeoModeLocal {
		t.Fatalf("查询方式未保存, got %q", got)
	}
	reloaded, err := store.LoadStore(path, "pw")
	if err != nil {
		t.Fatalf("重新加载数据失败: %v", err)
	}
	if got := reloaded.Snapshot().GeoMode; got != store.GeoModeLocal {
		t.Fatalf("查询方式未持久化, got %q", got)
	}

	// 页面应回显本地判断为选中状态
	page := httptest.NewRecorder()
	app.handleSecurity(page, httptest.NewRequest(http.MethodGet, "/security", nil))
	if !strings.Contains(page.Body.String(), `name="geo_mode" value="local" checked`) {
		t.Fatal("页面未回显本地判断选中状态")
	}

	// 非法值不应改变已保存的查询方式
	bad := httptest.NewRecorder()
	app.handleSecurityGeoSave(bad, securityFormRequest(map[string]string{"geo_mode": "bad"}))
	if got := st.Snapshot().GeoMode; got != store.GeoModeLocal {
		t.Fatalf("非法值不应修改查询方式, got %q", got)
	}
}

// TestSecurityGeoUpdateRequiresLocal 未选择本地判断时不允许手动检查更新
func TestSecurityGeoUpdateRequiresLocal(t *testing.T) {
	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	app.setStore(st)

	rec := httptest.NewRecorder()
	app.handleSecurityGeoUpdate(rec, securityFormRequest(nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("应重定向, got %d", rec.Code)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(loc.Query().Get("error"), "本地判断") {
		t.Fatalf("应提示先选择本地判断, location=%q", rec.Header().Get("Location"))
	}
}

// TestSecurityRuleSaveAndRender 保存规则后页面应展示, 并写入数据文件
func TestSecurityRuleSaveAndRender(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.dat")
	st, err := store.CreateStore(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	app.setStore(st)

	rec := httptest.NewRecorder()
	app.handleSecuritySave(rec, securityFormRequest(map[string]string{
		"name": "仅限本机", "action": store.RuleDeny, "source": store.SourceIPv4,
		"cidr": "127.0.0.1", "tag": "web, prod, web",
	}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("保存后应重定向, got %d", rec.Code)
	}
	rules := st.Snapshot().Rules
	if len(rules) != 1 || rules[0].CIDR != "127.0.0.1/32" {
		t.Fatalf("规则未正确保存: %+v", rules)
	}
	if want := []string{"web", "prod"}; strings.Join(rules[0].Tags, ",") != strings.Join(want, ",") {
		t.Fatalf("规则 Tag = %v, want %v", rules[0].Tags, want)
	}

	// 重新打开数据文件, 确认规则已持久化
	reloaded, err := store.LoadStore(path, "pw")
	if err != nil {
		t.Fatalf("重新加载数据失败: %v", err)
	}
	if len(reloaded.Snapshot().Rules) != 1 {
		t.Fatal("规则未写入数据文件")
	}

	pageRec := httptest.NewRecorder()
	app.handleSecurity(pageRec, httptest.NewRequest(http.MethodGet, "/security", nil))
	if pageRec.Code != http.StatusOK {
		t.Fatalf("页面渲染失败, status=%d", pageRec.Code)
	}
	body := pageRec.Body.String()
	if !strings.Contains(body, "安全规则") || !strings.Contains(body, "仅限本机") {
		t.Fatal("页面未展示规则内容")
	}

	// 按 Tag 筛选
	filtered := httptest.NewRecorder()
	app.handleSecurity(filtered, httptest.NewRequest(http.MethodGet, "/security?tag=web", nil))
	if !strings.Contains(filtered.Body.String(), "仅限本机") {
		t.Fatal("匹配 Tag 的规则应展示")
	}
	other := httptest.NewRecorder()
	app.handleSecurity(other, httptest.NewRequest(http.MethodGet, "/security?tag=other", nil))
	if strings.Contains(other.Body.String(), "仅限本机") {
		t.Fatal("不匹配 Tag 的规则不应展示")
	}
}

package store

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zngw/pff/internal/crypto"
)

func TestParseTags(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"web", []string{"web"}},
		{" web , prod ,,web ", []string{"web", "prod"}},
		{"a,b,a,c,b", []string{"a", "b", "c"}},
		{",,,", nil},
	}
	for _, c := range cases {
		if got := ParseTags(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParseTags(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestForwardNormalizeTags(t *testing.T) {
	f := Forward{Tags: []string{"web"}, Tag: "prod,web"}
	f.NormalizeTags()

	if want := []string{"web", "prod"}; !reflect.DeepEqual(f.Tags, want) {
		t.Fatalf("NormalizeTags tags = %v, want %v", f.Tags, want)
	}
	if f.Tag != "" {
		t.Fatalf("旧字段 Tag 应清空, got %q", f.Tag)
	}
	if !f.HasTag("prod") || f.HasTag("db") {
		t.Fatal("HasTag 结果不正确")
	}
}

// TestLoadStoreMigratesLegacyTag 旧数据只有单字符串 tag 字段, 加载后应迁移为 tags 列表
func TestLoadStoreMigratesLegacyTag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.dat")
	plain := `{"hint":"","keys":[],"forwards":[{"id":"f1","name":"旧数据","tag":"web, prod","local_port":5432,"target_addr":"localhost:5432","server_addr":"1.2.3.4:22","user":"root","password":"x"}]}`

	salt, err := crypto.NewSalt()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := crypto.Encrypt([]byte(plain), crypto.DeriveKey("pw", salt))
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte(fileMagic), salt...)
	raw = append(raw, ct...)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := LoadStore(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	f, ok := st.GetForward("f1")
	if !ok {
		t.Fatal("未找到迁移后的转发")
	}
	if want := []string{"web", "prod"}; !reflect.DeepEqual(f.Tags, want) {
		t.Fatalf("迁移后 tags = %v, want %v", f.Tags, want)
	}
	if f.Tag != "" {
		t.Fatalf("迁移后旧字段应为空, got %q", f.Tag)
	}
	if f.ListenHost() != ListenLoopback {
		t.Fatalf("旧数据未配置监听地址时应默认 %s, got %q", ListenLoopback, f.ListenHost())
	}
}

func TestAuthLabelLocalDirect(t *testing.T) {
	if got := (Forward{}).AuthLabel(nil); got != "本地直接转发" {
		t.Fatalf("本地直连 AuthLabel = %q", got)
	}
	ssh := Forward{ServerAddr: "1.2.3.4:22", Password: "x"}
	if got := ssh.AuthLabel(nil); got != "密码" {
		t.Fatalf("SSH 密码 AuthLabel = %q", got)
	}
}

// TestUpsertForwardCleansTags 保存时也应清洗标签并清空旧字段
func TestUpsertForwardCleansTags(t *testing.T) {
	st, err := CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	st.UpsertForward(Forward{ID: "f1", Tags: []string{" web ", "prod", "web"}, Tag: "db", SecurityTag: " sec "})
	f, _ := st.GetForward("f1")
	if want := []string{"web", "prod", "db"}; !reflect.DeepEqual(f.Tags, want) {
		t.Fatalf("tags = %v, want %v", f.Tags, want)
	}
	if f.Tag != "" {
		t.Fatalf("旧字段应为空, got %q", f.Tag)
	}
	if f.SecurityTag != "sec" {
		t.Fatalf("安全规则 Tag 应去掉空白, got %q", f.SecurityTag)
	}
}

func TestListenHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ListenLoopback},
		{ListenLoopback, ListenLoopback},
		{ListenAll, ListenAll},
		{"1.2.3.4", ListenLoopback}, // 非法值按默认处理
	}
	for _, c := range cases {
		if got := (Forward{ListenAddr: c.in}).ListenHost(); got != c.want {
			t.Errorf("ListenHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeListen(t *testing.T) {
	f := Forward{}
	f.NormalizeListen()
	if f.ListenAddr != ListenLoopback {
		t.Fatalf("空值应归一为 %s, got %q", ListenLoopback, f.ListenAddr)
	}
	f.ListenAddr = ListenAll
	f.NormalizeListen()
	if f.ListenAddr != ListenAll {
		t.Fatalf("0.0.0.0 应保留, got %q", f.ListenAddr)
	}
}

// TestSecurityRuleNormalize 规则保存前应清洗字段并纠正非法值
func TestSecurityRuleNormalize(t *testing.T) {
	r := SecurityRule{
		Name: "  x  ", Action: "bad", Source: "bad",
		Tags:    []string{" web ", "prod", "web"},
		Country: " 中国 ", Province: " 浙江 ", City: " 杭州 ",
		Rate: 5, RateUnit: "day",
	}
	r.Normalize()
	if r.Name != "x" {
		t.Fatalf("名称应去掉空白, got %q", r.Name)
	}
	if want := []string{"web", "prod"}; !reflect.DeepEqual(r.Tags, want) {
		t.Fatalf("Tag 应去重清洗, got %v want %v", r.Tags, want)
	}
	if !r.HasTag("prod") || r.HasTag("db") {
		t.Fatal("HasTag 结果不正确")
	}
	if r.Action != RuleAllow || r.Source != SourceIPv4 {
		t.Fatalf("非法动作/来源应回退到默认值, got action=%q source=%q", r.Action, r.Source)
	}
	if r.Country != "" || r.Province != "" || r.City != "" {
		t.Fatal("IP 规则应清空区域字段")
	}
	if r.Rate != 0 || r.RateUnit != "" {
		t.Fatalf("非限频规则应清空频率, got %d %q", r.Rate, r.RateUnit)
	}

	limit := SecurityRule{Action: RuleLimit, Source: SourceRegion, Country: " 中国 ", Rate: 0, RateUnit: "week"}
	limit.Normalize()
	if limit.Country != "中国" || limit.Rate != 60 || limit.RateUnit != RateMinute {
		t.Fatalf("限频规则默认值不正确: %+v", limit)
	}
	if limit.CIDR != "" {
		t.Fatal("区域规则应清空 CIDR")
	}
}

// TestSecurityRuleTexts 列表展示文本
func TestSecurityRuleTexts(t *testing.T) {
	cidr := SecurityRule{Source: SourceIPv6, CIDR: "2001:db8::/32"}
	if cidr.SourceText() != "IPv6" || cidr.MatchText() != "2001:db8::/32" {
		t.Fatalf("IPv6 文本不正确: %q %q", cidr.SourceText(), cidr.MatchText())
	}
	region := SecurityRule{Source: SourceRegion, Country: "中国", Province: "浙江"}
	if region.MatchText() != "中国 / 浙江" {
		t.Fatalf("区域文本 = %q", region.MatchText())
	}
	limit := SecurityRule{Action: RuleLimit, Rate: 30, RateUnit: RateHour}
	if limit.ActionText() != "限频" || limit.RateText() != "30 次/小时" {
		t.Fatalf("限频文本不正确: %q %q", limit.ActionText(), limit.RateText())
	}
	if (SecurityRule{Action: RuleAllow, Rate: 5}).RateText() != "" {
		t.Fatal("非限频规则不应显示频率")
	}
}

// TestRuleOrdering 规则匹配顺序即存储顺序, 上移/下移应交换位置
func TestRuleOrdering(t *testing.T) {
	st, err := CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"r1", "r2", "r3"} {
		st.UpsertRule(SecurityRule{ID: id, Name: id, Action: RuleAllow, Source: SourceIPv4, CIDR: "0.0.0.0/0"})
	}
	if !st.MoveRule("r3", -1) {
		t.Fatal("上移应成功")
	}
	rules := st.Snapshot().Rules
	got := []string{rules[0].ID, rules[1].ID, rules[2].ID}
	want := []string{"r1", "r3", "r2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("上移后顺序 = %v, want %v", got, want)
	}
	if st.MoveRule("r1", -1) {
		t.Fatal("第一条不能继续上移")
	}
	if !st.DeleteRule("r3") {
		t.Fatal("删除应成功")
	}
	if len(st.Snapshot().Rules) != 2 {
		t.Fatal("删除后应剩 2 条规则")
	}
}

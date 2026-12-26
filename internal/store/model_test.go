package store

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zngw/ssht/internal/crypto"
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
	st.UpsertForward(Forward{ID: "f1", Tags: []string{" web ", "prod", "web"}, Tag: "db"})
	f, _ := st.GetForward("f1")
	if want := []string{"web", "prod", "db"}; !reflect.DeepEqual(f.Tags, want) {
		t.Fatalf("tags = %v, want %v", f.Tags, want)
	}
	if f.Tag != "" {
		t.Fatalf("旧字段应为空, got %q", f.Tag)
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

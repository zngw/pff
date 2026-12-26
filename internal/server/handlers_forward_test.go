package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/zngw/pff/internal/store"
)

// TestTagsOfMultiple 多条转发的标签应合并去重, 并兼容旧版单标签字段
func TestTagsOfMultiple(t *testing.T) {
	data := store.StoreData{Forwards: []store.Forward{
		{Tags: []string{"web", "prod"}},
		{Tag: "prod,db"},
	}}
	got := tagsOf(data)
	want := []string{"db", "prod", "web"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tagsOf = %v, want %v", got, want)
	}
}

// TestParseForwardFormMultiTags 英文逗号分隔应拆成多个去重标签
func TestParseForwardFormMultiTags(t *testing.T) {
	form := url.Values{}
	form.Set("local_port", "5432")
	form.Set("target_addr", "localhost:5432")
	form.Set("server_addr", "1.2.3.4")
	form.Set("user", "root")
	form.Set("name", "测试")
	form.Set("password", "x")
	form.Set("tag", "web, prod, web")

	req := httptest.NewRequest(http.MethodPost, "/forward/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	f, errMsg := parseForwardForm(req)
	if errMsg != "" {
		t.Fatalf("解析表单失败: %s", errMsg)
	}
	if want := []string{"web", "prod"}; !reflect.DeepEqual(f.Tags, want) {
		t.Fatalf("tags = %v, want %v", f.Tags, want)
	}
	if !f.HasTag("prod") {
		t.Fatal("HasTag(prod) 应为 true")
	}
}

// TestParseForwardFormLocalDirect 远程服务器为空时应允许保存, 并清空 SSH 相关字段
func TestParseForwardFormLocalDirect(t *testing.T) {
	form := url.Values{}
	form.Set("local_port", "15432")
	form.Set("target_addr", "127.0.0.1:5432")
	form.Set("name", "本地直连")
	form.Set("user", "应被清空")
	form.Set("password", "应被清空")
	form.Set("key_id", "应被清空")

	req := httptest.NewRequest(http.MethodPost, "/forward/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	f, errMsg := parseForwardForm(req)
	if errMsg != "" {
		t.Fatalf("本地直接转发不应要求远程服务器/账号/认证, got: %s", errMsg)
	}
	if !f.IsLocalDirect() {
		t.Fatal("ServerAddr 为空时应判定为本地直接转发")
	}
	if f.User != "" || f.Password != "" || f.KeyID != "" {
		t.Fatalf("本地直接转发应清空 SSH 字段, got user=%q password=%q key=%q", f.User, f.Password, f.KeyID)
	}
	if f.ListenAddr != store.ListenLoopback {
		t.Fatalf("未指定监听地址时应默认 %s, got %q", store.ListenLoopback, f.ListenAddr)
	}
}

// TestParseForwardFormSSHNeedsAuth 配置了远程服务器时仍要求用户与认证方式
func TestParseForwardFormSSHNeedsAuth(t *testing.T) {
	form := url.Values{}
	form.Set("local_port", "15432")
	form.Set("target_addr", "127.0.0.1:5432")
	form.Set("server_addr", "1.2.3.4")
	form.Set("name", "SSH")
	form.Set("user", "root")

	req := httptest.NewRequest(http.MethodPost, "/forward/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if _, errMsg := parseForwardForm(req); errMsg == "" {
		t.Fatal("SSH 模式未配置认证方式时应报错")
	}
}

// TestParseForwardFormSecurityTag 转发应保存选择的安全规则 Tag, 留空表示不使用规则
func TestParseForwardFormSecurityTag(t *testing.T) {
	mkReq := func(tag string) *http.Request {
		form := url.Values{}
		form.Set("local_port", "15432")
		form.Set("target_addr", "127.0.0.1:5432")
		form.Set("name", "安全规则")
		form.Set("security_tag", tag)
		req := httptest.NewRequest(http.MethodPost, "/forward/save", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}

	f, errMsg := parseForwardForm(mkReq(" web "))
	if errMsg != "" {
		t.Fatalf("解析失败: %s", errMsg)
	}
	if f.SecurityTag != "web" {
		t.Fatalf("SecurityTag = %q, want web", f.SecurityTag)
	}

	f, errMsg = parseForwardForm(mkReq(""))
	if errMsg != "" {
		t.Fatalf("解析失败: %s", errMsg)
	}
	if f.SecurityTag != "" {
		t.Fatalf("留空时不应使用规则, got %q", f.SecurityTag)
	}
}

func TestParseForwardFormListenAddr(t *testing.T) {
	newReq := func(listen string) *http.Request {
		form := url.Values{}
		form.Set("local_port", "15432")
		form.Set("target_addr", "127.0.0.1:5432")
		form.Set("name", "监听地址")
		form.Set("listen_addr", listen)
		req := httptest.NewRequest(http.MethodPost, "/forward/save", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}

	f, errMsg := parseForwardForm(newReq(store.ListenAll))
	if errMsg != "" {
		t.Fatalf("0.0.0.0 应允许: %s", errMsg)
	}
	if f.ListenAddr != store.ListenAll {
		t.Fatalf("ListenAddr = %q, want %q", f.ListenAddr, store.ListenAll)
	}

	if _, errMsg := parseForwardForm(newReq("1.2.3.4")); errMsg == "" {
		t.Fatal("非法监听地址应报错")
	}
}

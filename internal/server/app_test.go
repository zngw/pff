package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zngw/ssht/internal/store"
)

// TestReloginKeepsManager 会话过期后重新登录, 不能重建管理器(否则会断开所有转发连接)
func TestReloginKeepsManager(t *testing.T) {
	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw123456")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	app.setStore(st)
	mgr := app.currentManager()

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=pw123456"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	app.handleLoginPost(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("登录成功应重定向, got %d", rec.Code)
	}
	if app.currentManager() != mgr {
		t.Fatal("重新登录不应重建 manager, 否则已有连接会被断开")
	}
}

// TestSessionSlidingRenewal 活跃访问时自动续期, 避免长期使用后被踢回登录页
func TestSessionSlidingRenewal(t *testing.T) {
	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	const token = "testtoken"
	app.mu.Lock()
	app.sessions[token] = time.Now().Add(time.Minute) // 即将过期
	app.mu.Unlock()

	called := false
	h := app.requireAuth(func(w http.ResponseWriter, r *http.Request) { called = true })
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	h(rec, req)

	if !called {
		t.Fatal("有效会话应放行")
	}
	app.mu.Lock()
	exp := app.sessions[token]
	app.mu.Unlock()
	if time.Until(exp) < sessionTTL/2 {
		t.Fatal("活跃访问应把会话续期")
	}
	found := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value == token && c.MaxAge > 0 {
			found = true
		}
	}
	if !found {
		t.Fatal("续期时应重新下发带 MaxAge 的会话 cookie")
	}
}

func TestWrongPasswordDoesNotLogin(t *testing.T) {
	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw123456")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	app.setStore(st)

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=bad"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	app.handleLoginPost(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("密码错误应停留在登录页, got %d", rec.Code)
	}
	if len(rec.Result().Cookies()) > 0 {
		t.Fatal("密码错误不应下发会话 cookie")
	}
}

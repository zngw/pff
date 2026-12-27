package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zngw/pff/internal/store"
)

func TestLoginGuardBackoff(t *testing.T) {
	g := newLoginGuard()
	now := time.Unix(1_700_000_000, 0)
	g.now = func() time.Time { return now }

	if wait, left := g.fail("1.2.3.4"); wait != 0 || left != 2 {
		t.Fatalf("第 1 次失败 = (%v, %d), want (0, 2)", wait, left)
	}
	if wait, left := g.fail("1.2.3.4"); wait != 0 || left != 1 {
		t.Fatalf("第 2 次失败 = (%v, %d), want (0, 1)", wait, left)
	}
	if wait, left := g.fail("1.2.3.4"); wait != loginBaseLock || left != 0 {
		t.Fatalf("第 3 次失败 = (%v, %d), want (%v, 0)", wait, left, loginBaseLock)
	}
	if d := g.wait("1.2.3.4"); d != loginBaseLock {
		t.Fatalf("等待期内 wait = %v, want %v", d, loginBaseLock)
	}
	// 其他客户端不受影响
	if d := g.wait("5.6.7.8"); d != 0 {
		t.Fatalf("其他 IP 不应被限制, wait = %v", d)
	}

	// 等待结束后允许再次尝试
	now = now.Add(loginBaseLock)
	if d := g.wait("1.2.3.4"); d != 0 {
		t.Fatalf("等待结束后 wait = %v, want 0", d)
	}

	// 继续失败, 等待时间翻倍
	if wait, _ := g.fail("1.2.3.4"); wait != 2*loginBaseLock {
		t.Fatalf("第 4 次失败等待 = %v, want %v", wait, 2*loginBaseLock)
	}

	// 登录成功后重新计数
	g.success("1.2.3.4")
	if wait, left := g.fail("1.2.3.4"); wait != 0 || left != 2 {
		t.Fatalf("成功登录后失败计数未清零: (%v, %d)", wait, left)
	}
}

func TestLoginGuardMaxLock(t *testing.T) {
	g := newLoginGuard()
	g.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	var wait time.Duration
	for i := 0; i < 20; i++ {
		wait, _ = g.fail("1.2.3.4")
	}
	if wait != loginMaxLock {
		t.Fatalf("连续失败 20 次等待 = %v, want %v", wait, loginMaxLock)
	}
}

func TestWaitText(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{30 * time.Second, "30 秒"},
		{time.Minute, "1 分钟"},
		{90 * time.Second, "1 分 30 秒"},
		{5 * time.Minute, "5 分钟"},
	}
	for _, tt := range tests {
		if got := waitText(tt.d); got != tt.want {
			t.Errorf("waitText(%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
}

// postLogin 发起一次登录请求
func postLogin(t *testing.T, app *App, pw string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password="+pw))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	app.handleLoginPost(rec, req)
	return rec
}

// TestLoginLockoutAfterStoreLoaded 数据已解锁时连续输错三次, 需要等待才能再次登录
func TestLoginLockoutAfterStoreLoaded(t *testing.T) {
	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw123456")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	app.setStore(st)

	now := time.Unix(1_700_000_000, 0)
	app.guard.now = func() time.Time { return now }

	for i := 0; i < loginFailThreshold; i++ {
		rec := postLogin(t, app, "bad")
		if rec.Code != http.StatusOK {
			t.Fatalf("第 %d 次密码错误应停留在登录页, got %d", i+1, rec.Code)
		}
		if len(rec.Result().Cookies()) > 0 {
			t.Fatalf("第 %d 次密码错误不应下发会话 cookie", i+1)
		}
	}

	// 等待期内即使密码正确也不允许登录
	rec := postLogin(t, app, "pw123456")
	if rec.Code != http.StatusOK {
		t.Fatalf("等待期内应停留在登录页, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "请等待") {
		t.Fatal("等待期内应提示需要等待")
	}
	if len(rec.Result().Cookies()) > 0 {
		t.Fatal("等待期内不应下发会话 cookie")
	}

	now = now.Add(loginBaseLock)
	rec = postLogin(t, app, "pw123456")
	if rec.Code != http.StatusFound {
		t.Fatalf("等待结束且密码正确应登录成功, got %d", rec.Code)
	}
	if len(rec.Result().Cookies()) == 0 {
		t.Fatal("登录成功应下发会话 cookie")
	}
}

// TestLoginLockoutBeforeStoreLoaded 服务重启后数据尚未解锁, 连续输错也要限制
func TestLoginLockoutBeforeStoreLoaded(t *testing.T) {
	dataPath := filepath.Join(t.TempDir(), "test.dat")
	if _, err := store.CreateStore(dataPath, "pw123456"); err != nil {
		t.Fatal(err)
	}
	app := NewApp(dataPath, templateFuncs()) // 模拟重启后尚未解锁
	now := time.Unix(1_700_000_000, 0)
	app.guard.now = func() time.Time { return now }

	for i := 0; i < loginFailThreshold; i++ {
		if rec := postLogin(t, app, "bad"); rec.Code != http.StatusOK {
			t.Fatalf("第 %d 次密码错误应停留在登录页, got %d", i+1, rec.Code)
		}
	}
	rec := postLogin(t, app, "pw123456")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "请等待") {
		t.Fatalf("等待期内应提示需要等待, code=%d", rec.Code)
	}
}

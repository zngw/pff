package server

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// TestFaviconServed 网站图标无需登录即可访问, 并返回有效的 ICO 数据
func TestFaviconServed(t *testing.T) {
	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	mux, err := newMux(app)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/favicon.ico 状态码 = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/x-icon" {
		t.Fatalf("Content-Type = %q, want image/x-icon", ct)
	}
	body := rec.Body.Bytes()
	if len(body) < 4 || body[0] != 0 || body[1] != 0 || body[2] != 1 || body[3] != 0 {
		t.Fatalf("返回内容不是 ICO(魔术头不符), 长度 = %d", len(body))
	}
}

// TestTemplatesLinkFavicon 页面需要声明图标, 避免浏览器请求默认 favicon.ico 时才生效
func TestTemplatesLinkFavicon(t *testing.T) {
	for _, name := range []string{"templates/layout.html", "templates/login.html"} {
		b, err := fs.ReadFile(embedFS, name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `href="/favicon.ico"`) {
			t.Fatalf("%s 未声明 favicon.ico", name)
		}
	}
}

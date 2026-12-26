package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zngw/pff/internal/store"
)

func TestBuildUpdateInfo(t *testing.T) {
	info := buildUpdateInfo("v1.0.0", "v1.1.0", "https://example.com/releases/tag/v1.1.0")
	if !info.HasUpdate {
		t.Fatal("远端版本更新时应提示更新")
	}
	if info.Latest != "v1.1.0" {
		t.Fatalf("Latest = %q, want v1.1.0", info.Latest)
	}
	if info.URL != "https://example.com/releases/tag/v1.1.0" {
		t.Fatalf("URL = %q, 应使用发布页地址", info.URL)
	}

	// 发布页地址缺失时回退到 releases 列表
	if info := buildUpdateInfo("v1.0.0", "v1.2.0", ""); info.URL != githubReleases {
		t.Fatalf("URL = %q, want %q", info.URL, githubReleases)
	}
	// 版本相同或更旧不提示; dev 版本无法比较也不提示
	if info := buildUpdateInfo("v1.1.0", "v1.1.0", ""); info.HasUpdate {
		t.Fatal("版本相同不应提示更新")
	}
	if info := buildUpdateInfo("dev", "v9.9.9", ""); info.HasUpdate {
		t.Fatal("dev 版本无法比较, 不应提示更新")
	}
}

// TestVersionEndpoint 版本接口无需登录即可访问, 且检查结果有缓存
func TestVersionEndpoint(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://example.com/releases/tag/v9.9.9"}`))
	}))
	defer srv.Close()

	oldAPI, oldURL, oldVersion := githubLatestAPI, githubLatestURL, Version
	githubLatestAPI, githubLatestURL = srv.URL+"/api", srv.URL+"/latest"
	Version = "v1.0.0"
	resetUpdateCache()
	t.Cleanup(func() {
		githubLatestAPI, githubLatestURL, Version = oldAPI, oldURL, oldVersion
		resetUpdateCache()
	})

	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())
	mux, err := newMux(app)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/version", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("第 %d 次请求状态码 = %d, want 200", i+1, rec.Code)
		}
		var info UpdateInfo
		if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
			t.Fatalf("解析响应失败: %v", err)
		}
		if info.Current != "v1.0.0" || info.Latest != "v9.9.9" || !info.HasUpdate {
			t.Fatalf("第 %d 次响应 = %+v", i+1, info)
		}
		if info.URL != "https://example.com/releases/tag/v9.9.9" {
			t.Fatalf("URL = %q", info.URL)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("检查结果应缓存, 访问 GitHub 次数 = %d, want 1", got)
	}
}

// TestPagesShowVersionAndRepo 页面需要显示版本号与 GitHub 链接, 并加载更新检查脚本
func TestPagesShowVersionAndRepo(t *testing.T) {
	old := Version
	Version = "v1.2.3"
	t.Cleanup(func() { Version = old })

	app := NewApp(filepath.Join(t.TempDir(), "unused.dat"), templateFuncs())

	check := func(name, body string) {
		t.Helper()
		for _, want := range []string{"v1.2.3", githubHome, `id="updateBadge"`, "/api/version"} {
			if !strings.Contains(body, want) {
				t.Fatalf("%s 缺少 %q", name, want)
			}
		}
	}

	rec := httptest.NewRecorder()
	app.handleLoginGet(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	check("登录页", rec.Body.String())

	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw123456")
	if err != nil {
		t.Fatal(err)
	}
	app.setStore(st)
	rec = httptest.NewRecorder()
	app.handleForwards(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	check("转发列表页", rec.Body.String())
}

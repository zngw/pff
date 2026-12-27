// Package server 提供 Web 界面与 HTTP 接口
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/zngw/pff/internal/forward"
	"github.com/zngw/pff/internal/security"
	"github.com/zngw/pff/internal/store"
)

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

const sessionCookie = "pff_sid"
const sessionTTL = 30 * 24 * time.Hour // 记住登录 30 天, 访问时自动续期

// App 保存全局运行时状态: 当前解锁的数据、转发管理器、会话
type App struct {
	mu       sync.Mutex
	dataPath string
	store    *store.Store
	mgr      *forward.Manager
	sessions map[string]time.Time
	guard    *loginGuard
	tmpls    map[string]*template.Template
}

// NewApp 创建服务实例, 每个页面独立解析一套模板(layout + 页面), 避免公共 define 名冲突
func NewApp(dataPath string, funcs template.FuncMap) *App {
	mk := func(files ...string) *template.Template {
		return template.Must(template.New("").Funcs(funcs).ParseFS(embedFS, files...))
	}
	return &App{
		dataPath: dataPath,
		sessions: map[string]time.Time{},
		guard:    newLoginGuard(),
		tmpls: map[string]*template.Template{
			"login":    mk("templates/login.html", "templates/version.html"),
			"forwards": mk("templates/layout.html", "templates/version.html", "templates/forwards.html"),
			"security": mk("templates/layout.html", "templates/version.html", "templates/security.html"),
			"keys":     mk("templates/layout.html", "templates/version.html", "templates/keys.html"),
			"password": mk("templates/layout.html", "templates/version.html", "templates/password.html"),
		},
	}
}

// setStore 加载/切换数据, 同时重建转发管理器(旧的先全部断开)
func (a *App) setStore(s *store.Store) {
	a.mu.Lock()
	if a.mgr != nil {
		a.mgr.StopAll()
	}
	a.store = s
	a.mgr = forward.NewManager(s)
	a.mu.Unlock()

	// 选择本地 ip2region 时提前加载数据; 数据文件缺失则在后台立即下载
	if s != nil && store.NormalizeGeoMode(s.Snapshot().GeoMode) == store.GeoModeLocal {
		if mgr := security.CurrentGeoManager(); mgr != nil {
			go func() {
				_ = mgr.Prepare()
				if !mgr.FilesReady() {
					_ = mgr.UpdateIfNeeded(context.Background())
				}
			}()
		}
	}
}

// geoMode 返回当前数据中选择的归属地查询方式, 未解锁时返回空
func (a *App) geoMode() string {
	s := a.currentStore()
	if s == nil {
		return ""
	}
	return s.Snapshot().GeoMode
}

func (a *App) currentStore() *store.Store {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.store
}

func (a *App) currentManager() *forward.Manager {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.mgr
}

// sessionLookup 查找并校验会话, 返回 token 与过期时间
func (a *App) sessionLookup(r *http.Request) (string, time.Time, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return "", time.Time{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sessions[c.Value]
	if !ok || !time.Now().Before(exp) {
		return "", time.Time{}, false
	}
	return c.Value, exp, true
}

func (a *App) authed(r *http.Request) bool {
	_, _, ok := a.sessionLookup(r)
	return ok
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL / time.Second),
	})
}

func (a *App) createSession(w http.ResponseWriter) {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	a.mu.Lock()
	a.sessions[token] = time.Now().Add(sessionTTL)
	now := time.Now()
	for k, exp := range a.sessions {
		if now.After(exp) {
			delete(a.sessions, k)
		}
	}
	a.mu.Unlock()
	setSessionCookie(w, token)
}

func (a *App) destroySession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true})
}

// requireAuth 保护需要登录的页面和接口
func (a *App) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, exp, ok := a.sessionLookup(r)
		if !ok {
			if r.URL.Path == "/api/status" {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`[{"status":"unauthorized"}]`))
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		// 滑动续期: 剩余有效期不足一半时延长, 避免长时间使用后被踢回登录页
		if time.Until(exp) < sessionTTL/2 {
			a.mu.Lock()
			a.sessions[token] = time.Now().Add(sessionTTL)
			a.mu.Unlock()
			setSessionCookie(w, token)
		}
		next(w, r)
	}
}

// stopAll 停止所有转发(退出登录/重置/关服务时调用)
func (a *App) stopAll() {
	a.mu.Lock()
	mgr := a.mgr
	a.mu.Unlock()
	if mgr != nil {
		mgr.StopAll()
	}
}

func (a *App) render(w http.ResponseWriter, page, tplName string, data any) {
	t := a.tmpls[page]
	if t == nil {
		http.Error(w, "模板不存在: "+page, http.StatusInternalServerError)
		return
	}
	if err := t.ExecuteTemplate(w, tplName, data); err != nil {
		log.Printf("渲染模板 %s/%s 失败: %v", page, tplName, err)
	}
}

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"urlquery": url.QueryEscape,
		"add1":     func(i int) int { return i + 1 },
		"sub1":     func(i int) int { return i - 1 },
		"version":  func() string { return Version },
		"repo":     func() string { return githubHome },
		"releases": func() string { return githubReleases },
		"size": func(n int64) string {
			if n < 1024 {
				return fmt.Sprintf("%d B", n)
			}
			units := []string{"KB", "MB", "GB"}
			v := float64(n)
			i := -1
			for v >= 1024 && i < len(units)-1 {
				v /= 1024
				i++
			}
			return fmt.Sprintf("%.1f %s", v, units[i])
		},
		"timeText": func(t time.Time) string {
			if t.IsZero() {
				return "从未"
			}
			return t.Format("2006-01-02 15:04:05")
		},
		"statusText": func(s string) string {
			switch s {
			case "connected":
				return "已连接"
			case "connecting":
				return "连接中"
			case "reconnecting":
				return "重连中"
			case "error":
				return "连接失败"
			default:
				return "未连接"
			}
		},
	}
}

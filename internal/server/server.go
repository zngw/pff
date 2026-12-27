package server

import (
	"context"
	"io/fs"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"github.com/zngw/pff/internal/security"
)

// Run 启动 HTTP 服务并阻塞, 直到服务出错或 ctx 被取消
func Run(ctx context.Context, addr, dataPath string) error {
	app := NewApp(dataPath, templateFuncs())
	// 初始化本地 ip2region 支持(数据文件与数据文件放在同一目录下的 ip2region 子目录)
	security.InitGeo(ctx, filepath.Dir(dataPath), app.geoMode)
	mux, err := newMux(app)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("端口转发防火墙 %s 已启动: http://%s (数据文件: %s)", Version, addr, dataPath)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Println("正在关闭...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		app.stopAll()
		log.Println("已退出")
		return nil
	}
}

// newMux 注册所有路由; 单独抽出便于测试
func newMux(app *App) (*http.ServeMux, error) {
	staticFS, err := fs.Sub(embedFS, "static")
	if err != nil {
		return nil, err
	}
	icon, err := fs.ReadFile(embedFS, "static/favicon.ico")
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	// 网站图标: 直接内嵌返回, 无需登录
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Length", strconv.Itoa(len(icon)))
		_, _ = w.Write(icon)
	})
	mux.HandleFunc("GET /login", app.handleLoginGet)
	mux.HandleFunc("POST /login", app.handleLoginPost)
	mux.HandleFunc("POST /logout", app.handleLogout)
	mux.HandleFunc("POST /reset", app.handleReset)
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))
	// 版本与更新检查: 无需登录, 登录页也会显示版本与更新提示
	mux.HandleFunc("GET /api/version", handleVersion)

	mux.HandleFunc("GET /{$}", app.requireAuth(app.handleForwards))
	mux.HandleFunc("POST /forward/save", app.requireAuth(app.handleForwardSave))
	mux.HandleFunc("POST /forward/delete", app.requireAuth(app.handleForwardDelete))
	mux.HandleFunc("POST /forward/connect", app.requireAuth(app.handleForwardConnect))
	mux.HandleFunc("POST /forward/disconnect", app.requireAuth(app.handleForwardDisconnect))
	mux.HandleFunc("POST /forward/batch", app.requireAuth(app.handleForwardBatch))
	mux.HandleFunc("GET /security", app.requireAuth(app.handleSecurity))
	mux.HandleFunc("POST /security/save", app.requireAuth(app.handleSecuritySave))
	mux.HandleFunc("POST /security/delete", app.requireAuth(app.handleSecurityDelete))
	mux.HandleFunc("POST /security/move", app.requireAuth(app.handleSecurityMove))
	mux.HandleFunc("POST /security/geo", app.requireAuth(app.handleSecurityGeoSave))
	mux.HandleFunc("POST /security/geo/update", app.requireAuth(app.handleSecurityGeoUpdate))
	mux.HandleFunc("GET /keys", app.requireAuth(app.handleKeys))
	mux.HandleFunc("POST /key/save", app.requireAuth(app.handleKeySave))
	mux.HandleFunc("POST /key/delete", app.requireAuth(app.handleKeyDelete))
	mux.HandleFunc("GET /password", app.requireAuth(app.handlePasswordPage))
	mux.HandleFunc("POST /password/change", app.requireAuth(app.handlePasswordChange))
	mux.HandleFunc("GET /api/status", app.requireAuth(app.handleStatus))
	return mux, nil
}

package server

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	glog "github.com/zngw/golib/log"

	"github.com/zngw/pff/internal/store"
)

type LoginPage struct {
	Mode  string // "login" | "setup"
	Hint  string
	Error string
}

func (a *App) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	if a.authed(r) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	s := a.currentStore()
	mode := "login"
	hint := ""
	if s == nil {
		if fileExists(a.dataPath) {
			mode = "login" // 数据文件存在但当前进程未解锁(如重启后)
		} else {
			mode = "setup" // 首次使用
		}
	} else {
		hint = s.Hint()
	}
	a.render(w, "login", "login", LoginPage{Mode: mode, Hint: hint})
}

func (a *App) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	key := loginKey(r)
	// 连续输错达到阈值后, 等待期内直接拒绝, 不再校验密码
	if wait := a.guard.wait(key); wait > 0 {
		a.renderLoginError(w, "密码错误次数过多，请等待 "+waitText(wait)+" 后再试")
		return
	}

	pw := r.FormValue("password")
	if pw == "" {
		a.renderLoginError(w, "密码不能为空")
		return
	}

	s := a.currentStore()
	if s == nil {
		if fileExists(a.dataPath) {
			st, err := store.LoadStore(a.dataPath, pw)
			if err != nil {
				if errors.Is(err, store.ErrWrongPassword) {
					a.renderLoginFailure(w, key)
					return
				}
				a.renderLoginError(w, "读取数据文件失败: "+err.Error())
				return
			}
			s = st
		} else {
			st, err := store.CreateStore(a.dataPath, pw)
			if err != nil {
				a.renderLoginError(w, "创建数据文件失败: "+err.Error())
				return
			}
			s = st
		}
		a.setStore(s)
	} else {
		if !s.VerifyPassword(pw) {
			a.renderLoginFailure(w, key)
			return
		}
		// 数据已解锁(例如会话过期后重新登录), 只创建新会话;
		// 不重建管理器, 保持已有转发连接不中断
	}
	a.guard.success(key)
	a.createSession(w)
	http.Redirect(w, r, "/", http.StatusFound)
}

// renderLoginFailure 记录一次密码错误; 达到阈值后提示需要等待, 防止暴力破解
func (a *App) renderLoginFailure(w http.ResponseWriter, key string) {
	wait, left := a.guard.fail(key)
	if wait > 0 {
		glog.Warn("登录失败: 客户端 %s 连续密码错误, 需等待 %s", key, waitText(wait))
		a.renderLoginError(w, "密码错误次数过多，请等待 "+waitText(wait)+" 后再试")
		return
	}
	glog.Warn("登录失败: 客户端 %s 密码错误, 还可尝试 %d 次", key, left)
	a.renderLoginError(w, fmt.Sprintf("密码错误，还可尝试 %d 次", left))
}

func (a *App) renderLoginError(w http.ResponseWriter, msg string) {
	mode := "login"
	hint := ""
	if s := a.currentStore(); s != nil {
		hint = s.Hint()
	} else if !fileExists(a.dataPath) {
		mode = "setup"
	}
	a.render(w, "login", "login", LoginPage{Mode: mode, Hint: hint, Error: msg})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	a.destroySession(w, r)
	a.stopAll()
	http.Redirect(w, r, "/login", http.StatusFound)
}

// handleReset 清空全部数据, 回到首次使用状态(忘记密码时的最后手段)
func (a *App) handleReset(w http.ResponseWriter, r *http.Request) {
	a.destroySession(w, r)
	a.stopAll()
	a.mu.Lock()
	a.store = nil
	a.mgr = nil
	a.sessions = map[string]time.Time{}
	a.mu.Unlock()
	a.guard.resetAll()
	_ = os.Remove(a.dataPath)
	_ = os.Remove(a.dataPath + ".tmp")
	http.Redirect(w, r, "/login", http.StatusFound)
}

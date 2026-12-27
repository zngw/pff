package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// loginFailThreshold 连续失败达到该次数后开始等待
	loginFailThreshold = 3
	// loginBaseLock 首次等待时长, 之后每多失败一次翻倍
	loginBaseLock = 30 * time.Second
	// loginMaxLock 最长等待时长
	loginMaxLock = 5 * time.Minute
	// loginStateTTL 失败记录保留时长, 超过后清理
	loginStateTTL = 24 * time.Hour
)

// loginGuard 按客户端 IP 统计连续登录失败次数, 达到阈值后要求等待, 防止密码爆破
type loginGuard struct {
	mu     sync.Mutex
	now    func() time.Time
	states map[string]*loginState
	swept  time.Time // 上次清理时间
}

type loginState struct {
	fails int       // 连续失败次数, 登录成功后清零
	until time.Time // 需要等待到的时间
	last  time.Time // 最后一次失败时间
}

func newLoginGuard() *loginGuard {
	return &loginGuard{now: time.Now, states: make(map[string]*loginState)}
}

// wait 返回该客户端还需要等待的时长, 0 表示现在可以尝试登录
func (g *loginGuard) wait(key string) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()

	st := g.states[key]
	if st == nil {
		return 0
	}
	if d := st.until.Sub(g.now()); d > 0 {
		return d
	}
	return 0
}

// fail 记录一次密码错误, 返回需要等待的时长(0 表示未触发等待)和剩余可尝试次数
func (g *loginGuard) fail(key string) (time.Duration, int) {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.now()
	g.sweepLocked(now)

	st := g.states[key]
	if st == nil {
		st = &loginState{}
		g.states[key] = st
	}
	st.fails++
	st.last = now
	if st.fails < loginFailThreshold {
		return 0, loginFailThreshold - st.fails
	}

	// 从 30 秒开始翻倍, 最长 5 分钟; 每次失败都会重新计时
	lock := loginBaseLock
	for i := loginFailThreshold; i < st.fails && lock < loginMaxLock; i++ {
		lock *= 2
	}
	if lock > loginMaxLock {
		lock = loginMaxLock
	}
	st.until = now.Add(lock)
	return lock, 0
}

// success 登录成功后清除该客户端的失败记录, 下次重新计数
func (g *loginGuard) success(key string) {
	g.mu.Lock()
	delete(g.states, key)
	g.mu.Unlock()
}

// resetAll 清空所有失败记录(重置数据后调用)
func (g *loginGuard) resetAll() {
	g.mu.Lock()
	g.states = make(map[string]*loginState)
	g.swept = time.Time{}
	g.mu.Unlock()
}

// sweepLocked 定期清理长期未活动的记录, 避免内存随 IP 数无限增长
func (g *loginGuard) sweepLocked(now time.Time) {
	if len(g.states) < 1024 || now.Sub(g.swept) < time.Hour {
		return
	}
	g.swept = now
	for key, st := range g.states {
		if now.Sub(st.last) > loginStateTTL {
			delete(g.states, key)
		}
	}
}

// loginKey 以客户端 IP 作为限制单位, 无法解析时退化为原始地址
func loginKey(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

// waitText 把等待时长转成便于阅读的中文提示
func waitText(d time.Duration) string {
	secs := int((d + time.Second - 1) / time.Second)
	if secs < 60 {
		return fmt.Sprintf("%d 秒", secs)
	}
	if secs%60 == 0 {
		return fmt.Sprintf("%d 分钟", secs/60)
	}
	return fmt.Sprintf("%d 分 %d 秒", secs/60, secs%60)
}

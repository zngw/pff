package security

import (
	"sync"
	"time"
)

// rateLimiter 按 key(规则+客户端 IP)统计固定窗口内的新连接数
type rateLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	buckets map[string]*rateBucket
	swept   time.Time // 上次清理时间
}

type rateBucket struct {
	start time.Time
	count int
	last  time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{now: time.Now, buckets: make(map[string]*rateBucket)}
}

// allow 记录一次新连接, 返回是否未超过窗口内的次数上限
func (l *rateLimiter) allow(key string, window time.Duration, limit int) bool {
	if limit <= 0 || window <= 0 {
		return true
	}
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(now)

	b := l.buckets[key]
	if b == nil || now.Sub(b.start) >= window {
		b = &rateBucket{start: now}
		l.buckets[key] = b
	}
	b.count++
	b.last = now
	return b.count <= limit
}

// sweepLocked 定期清理长时间未访问的计数, 避免内存随 IP 数无限增长
func (l *rateLimiter) sweepLocked(now time.Time) {
	if len(l.buckets) < 4096 || now.Sub(l.swept) < time.Minute {
		return
	}
	l.swept = now
	for k, b := range l.buckets {
		if now.Sub(b.last) > time.Hour {
			delete(l.buckets, k)
		}
	}
}

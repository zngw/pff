package forward

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/zngw/pff/internal/store"
)

// testSSHServer 是最小的 SSH 服务端, 仅用于测试连接/保活/重连
type testSSHServer struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func startTestSSH(t *testing.T, addr string) *testSSHServer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw" {
				return nil, nil
			}
			return nil, errors.New("bad password")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &testSSHServer{ln: ln}
	go s.serve(cfg)
	return s
}

func (s *testSSHServer) serve(cfg *ssh.ServerConfig) {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		go func() {
			sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			for nc := range chans {
				_ = nc.Reject(ssh.UnknownChannelType, "test server: no channels")
			}
			_ = sc.Close()
		}()
	}
}

func (s *testSSHServer) Addr() string { return s.ln.Addr().String() }

func (s *testSSHServer) Close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.conns = nil
	s.mu.Unlock()
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitStatus(t *testing.T, m *Manager, id, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if m.State(id).Status == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等待状态 %q 超时, 当前: %+v", want, m.State(id))
}

func TestAutoReconnect(t *testing.T) {
	// 缩短保活/重连间隔以便测试
	oldInterval, oldTimeout := keepaliveInterval, keepaliveTimeout
	oldMin, oldMax := reconnectMinDelay, reconnectMaxDelay
	keepaliveInterval = 100 * time.Millisecond
	keepaliveTimeout = 50 * time.Millisecond
	reconnectMinDelay = 50 * time.Millisecond
	reconnectMaxDelay = 200 * time.Millisecond
	defer func() {
		keepaliveInterval, keepaliveTimeout = oldInterval, oldTimeout
		reconnectMinDelay, reconnectMaxDelay = oldMin, oldMax
	}()

	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw")
	if err != nil {
		t.Fatal(err)
	}

	server := startTestSSH(t, "127.0.0.1:0")
	addr := server.Addr()

	f := store.Forward{
		ID: "f1", Name: "test", LocalPort: freePort(t),
		TargetAddr: "127.0.0.1:1", ServerAddr: addr,
		User: "u", Password: "pw",
	}

	m := NewManager(st)
	defer m.StopAll()

	if err := m.Connect(f); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStatus(t, m, "f1", "connected", 2*time.Second)

	// 关闭服务器模拟被动断开
	server.Close()
	waitStatus(t, m, "f1", "reconnecting", 3*time.Second)

	// 服务器恢复后应自动重连成功
	server2 := startTestSSH(t, addr)
	defer server2.Close()
	waitStatus(t, m, "f1", "connected", 6*time.Second)

	// 手动断开后不再重连
	m.Disconnect("f1")
	waitStatus(t, m, "f1", "disconnected", time.Second)
}

// startEchoServer 启动一个把收到的数据原样返回的 TCP 服务, 用作本地转发目标
func startEchoServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln
}

// TestLocalDirectListenAll 监听地址选 0.0.0.0 时也能正常转发(本机通过 127.0.0.1 访问)
func TestLocalDirectListenAll(t *testing.T) {
	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	echo := startEchoServer(t)

	f := store.Forward{
		ID: "all1", Name: "all", LocalPort: freePort(t),
		ListenAddr: store.ListenAll, TargetAddr: echo.Addr().String(),
	}
	m := NewManager(st)
	defer m.StopAll()

	if err := m.Connect(f); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStatus(t, m, "all1", "connected", 2*time.Second)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", f.LocalPort), time.Second)
	if err != nil {
		t.Fatalf("连接 0.0.0.0 监听端口失败: %v", err)
	}
	defer conn.Close()

	msg := []byte("listen-all")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("读取回显失败: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("回显 = %q, want %q", buf, msg)
	}
}

// TestLocalDirectForward 远程服务器地址留空时, 应在本地监听并直接转发到目标地址
func TestLocalDirectForward(t *testing.T) {
	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	echo := startEchoServer(t)

	f := store.Forward{
		ID: "local1", Name: "local", LocalPort: freePort(t),
		TargetAddr: echo.Addr().String(), // ServerAddr 留空 => 本地直接转发
	}
	if !f.IsLocalDirect() {
		t.Fatal("ServerAddr 为空时应判定为本地直接转发")
	}

	m := NewManager(st)
	defer m.StopAll()

	if err := m.Connect(f); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStatus(t, m, "local1", "connected", 2*time.Second)

	local := fmt.Sprintf("127.0.0.1:%d", f.LocalPort)
	conn, err := net.DialTimeout("tcp", local, time.Second)
	if err != nil {
		t.Fatalf("连接本地监听端口失败: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-local-forward")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("读取回显失败: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("回显 = %q, want %q", buf, msg)
	}

	m.Disconnect("local1")
	waitStatus(t, m, "local1", "disconnected", time.Second)

	// 断开后本地端口应释放
	deadline := time.Now().Add(time.Second)
	for {
		c, err := net.DialTimeout("tcp", local, 100*time.Millisecond)
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			t.Fatal("断开后本地端口仍在监听")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSecurityRuleBlocksLocalConn 拒绝规则只对选择了对应 Tag 的转发生效
func TestSecurityRuleBlocksLocalConn(t *testing.T) {
	st, err := store.CreateStore(filepath.Join(t.TempDir(), "test.dat"), "pw")
	if err != nil {
		t.Fatal(err)
	}
	echo := startEchoServer(t)
	st.UpsertRule(store.SecurityRule{
		ID: "deny-local", Name: "拒绝本机", Action: store.RuleDeny,
		Source: store.SourceIPv4, CIDR: "127.0.0.1/32", Tags: []string{"web"},
	})

	f := store.Forward{
		ID: "sec1", Name: "sec", LocalPort: freePort(t),
		TargetAddr: echo.Addr().String(), SecurityTag: "web",
	}
	m := NewManager(st)
	defer m.StopAll()
	if err := m.Connect(f); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStatus(t, m, "sec1", "connected", 2*time.Second)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", f.LocalPort), time.Second)
	if err != nil {
		t.Fatalf("连接本地监听端口失败: %v", err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 4)
	if n, err := conn.Read(buf); err == nil && n > 0 {
		t.Fatalf("连接应被安全规则拦截, 却收到回显 %q", buf[:n])
	}
	_ = conn.Close()
	m.Disconnect("sec1")

	// 同一个转发不选 Tag 时不使用任何规则, 应正常回显
	f2 := store.Forward{
		ID: "sec2", Name: "sec-no-tag", LocalPort: freePort(t),
		TargetAddr: echo.Addr().String(),
	}
	if err := m.Connect(f2); err != nil {
		t.Fatalf("Connect 无规则转发: %v", err)
	}
	waitStatus(t, m, "sec2", "connected", 2*time.Second)
	conn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", f2.LocalPort), time.Second)
	if err != nil {
		t.Fatalf("连接本地监听端口失败: %v", err)
	}
	defer conn2.Close()
	if _, err := conn2.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf2 := make([]byte, 4)
	if _, err := io.ReadFull(conn2, buf2); err != nil {
		t.Fatalf("未选择 Tag 时不应被拦截: %v", err)
	}
	if string(buf2) != "pong" {
		t.Fatalf("回显 = %q, want pong", buf2)
	}
}

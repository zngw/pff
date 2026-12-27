package security

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lionsoul2014/ip2region/binding/golang/service"
	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
	glog "github.com/zngw/golib/log"

	"github.com/zngw/pff/internal/store"
)

// 本地 ip2region 数据文件与更新检查的约定
const (
	ip2regionDirName    = "ip2region"        // 数据文件所在子目录(相对于数据文件目录)
	ip2regionV4File     = "ip2region_v4.xdb" // IPv4 数据文件
	ip2regionV6File     = "ip2region_v6.xdb" // IPv6 数据文件
	ip2regionSearchers  = 8                  // 查询器数量, 区域规则只在新建连接时查询
	ip2regionUpdateHour = 3                  // 每天凌晨 3 点检查数据更新
	// 检查远端文件大小的超时
	ip2regionSizeTimeout = 30 * time.Second
	// 下载不限制总时长(代理可能很慢), 但超过该时间没有收到数据视为连接失效
	ip2regionStallTimeout = 3 * time.Minute
	// 探测数据源速度时最多读取的字节数与超时
	ip2regionProbeBytes   = 128 << 10
	ip2regionProbeTimeout = 15 * time.Second
	// 主地址速度不低于该值时不再切换到镜像, 保证数据来源稳定
	ip2regionPrimaryMinSpeed = 256 << 10
)

// ip2region 数据文件地址, 单独定义为变量便于测试替换
var (
	ip2regionV4URL = "https://ghpro.zngw.cc/https://raw.githubusercontent.com/lionsoul2014/ip2region/refs/heads/master/data/ip2region_v4.xdb"
	ip2regionV6URL = "https://ghpro.zngw.cc/https://raw.githubusercontent.com/lionsoul2014/ip2region/refs/heads/master/data/ip2region_v6.xdb"

	// 镜像地址: 与主地址指向同一份数据, 主地址不可用或速度过低时使用.
	// jsDelivr 对单个文件有 20MB 限制, 所以 IPv6 数据(约 37MB)只能走 ghproxy.net.
	ip2regionV4Mirrors = []string{
		"https://gcore.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
		"https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
		"https://ghproxy.net/https://raw.githubusercontent.com/lionsoul2014/ip2region/refs/heads/master/data/ip2region_v4.xdb",
	}
	ip2regionV6Mirrors = []string{
		"https://ghproxy.net/https://raw.githubusercontent.com/lionsoul2014/ip2region/refs/heads/master/data/ip2region_v6.xdb",
	}
)

// regionSearcher 是 ip2region 查询服务需要的最小接口, 便于测试替换
type regionSearcher interface {
	Search(ip any) (string, error)
	Close()
}

// GeoStatus 是本地 ip2region 数据的当前状态, 用于安全规则页面展示
type GeoStatus struct {
	Dir         string
	V4Path      string
	V6Path      string
	V4Size      int64
	V6Size      int64
	V4Ready     bool
	V6Ready     bool
	Ready       bool // 查询服务是否已加载
	Downloading bool
	LastCheck   time.Time
	LastUpdate  time.Time
	LastError   string
}

// GeoManager 负责本地 ip2region 数据文件的加载、下载与定时更新
type GeoManager struct {
	dir       string
	client    *http.Client
	v4URL     string
	v6URL     string
	v4Mirrors []string
	v6Mirrors []string
	// verifyFile 在下载完成后校验数据文件, 默认使用 ip2region 自带的校验
	verifyFile func(string) error

	mu          sync.RWMutex
	svc         regionSearcher
	tried       bool // 是否已尝试加载当前文件, 避免文件损坏时每个连接都重复加载
	loadErr     string
	downloading bool
	lastCheck   time.Time
	lastUpdate  time.Time
	lastError   string

	opMu sync.Mutex // 串行化加载与更新操作
}

// newGeoManager 创建本地 ip2region 管理器, dir 是数据文件所在目录
func newGeoManager(dir string) *GeoManager {
	return &GeoManager{
		dir:        dir,
		client:     newGeoHTTPClient(),
		v4URL:      ip2regionV4URL,
		v6URL:      ip2regionV6URL,
		v4Mirrors:  append([]string(nil), ip2regionV4Mirrors...),
		v6Mirrors:  append([]string(nil), ip2regionV6Mirrors...),
		verifyFile: xdb.VerifyFromFile,
	}
}

// newGeoHTTPClient 使用不限制总时长的客户端(数据文件较大且代理可能很慢),
// 连接建立与响应头有独立超时, 下载过程由 downloadFile 的停滞检测兜底.
func newGeoHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
		},
	}
}

var (
	geoManagerMu sync.RWMutex
	geoManager   *GeoManager
)

// InitGeo 初始化本地 ip2region 支持并启动每日更新检查, 重复调用返回同一实例.
// mode 用于判断当前是否选择了本地判断, 未选择时每日检查不做任何事.
func InitGeo(ctx context.Context, dataDir string, mode func() string) *GeoManager {
	geoManagerMu.Lock()
	if geoManager != nil {
		m := geoManager
		geoManagerMu.Unlock()
		return m
	}
	m := newGeoManager(filepath.Join(dataDir, ip2regionDirName))
	geoManager = m
	geoManagerMu.Unlock()
	go m.runDaily(ctx, mode)
	return m
}

// CurrentGeoManager 返回全局本地归属地管理器, 未初始化时返回 nil
func CurrentGeoManager() *GeoManager {
	geoManagerMu.RLock()
	defer geoManagerMu.RUnlock()
	return geoManager
}

func (m *GeoManager) v4Path() string { return filepath.Join(m.dir, ip2regionV4File) }
func (m *GeoManager) v6Path() string { return filepath.Join(m.dir, ip2regionV6File) }

// FilesReady 表示 IPv4 与 IPv6 数据文件都存在
func (m *GeoManager) FilesReady() bool {
	_, v4OK := fileSize(m.v4Path())
	_, v6OK := fileSize(m.v6Path())
	return v4OK && v6OK
}

// Ready 表示查询服务已经加载
func (m *GeoManager) Ready() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.svc != nil
}

// Status 返回数据文件与更新状态
func (m *GeoManager) Status() GeoStatus {
	st := GeoStatus{Dir: m.dir, V4Path: m.v4Path(), V6Path: m.v6Path()}
	if size, ok := fileSize(st.V4Path); ok {
		st.V4Size, st.V4Ready = size, true
	}
	if size, ok := fileSize(st.V6Path); ok {
		st.V6Size, st.V6Ready = size, true
	}
	m.mu.RLock()
	st.Ready = m.svc != nil
	st.Downloading = m.downloading
	st.LastCheck = m.lastCheck
	st.LastUpdate = m.lastUpdate
	st.LastError = m.lastError
	m.mu.RUnlock()
	return st
}

// Prepare 强制重新加载本地数据文件(数据文件已存在时立即生效)
func (m *GeoManager) Prepare() error {
	m.mu.Lock()
	m.tried = false
	m.loadErr = ""
	m.mu.Unlock()
	return m.LoadIfReady()
}

// LoadIfReady 在数据文件存在时加载查询服务; 已加载或已失败过则直接返回
func (m *GeoManager) LoadIfReady() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.loadIfReadyLocked()
}

func (m *GeoManager) loadIfReadyLocked() error {
	m.mu.RLock()
	ready := m.svc != nil
	tried := m.tried
	loadErr := m.loadErr
	m.mu.RUnlock()
	if ready {
		return nil
	}
	if tried {
		if loadErr != "" {
			return errors.New(loadErr)
		}
		return errors.New("本地 ip2region 数据尚未就绪")
	}
	_, v4OK := fileSize(m.v4Path())
	_, v6OK := fileSize(m.v6Path())
	if !v4OK && !v6OK {
		return errors.New("本地 ip2region 数据文件不存在")
	}
	return m.loadServiceLocked()
}

// Lookup 使用本地 ip2region 数据查询 IP 归属地
func (m *GeoManager) Lookup(addr netip.Addr) (GeoInfo, error) {
	if err := m.LoadIfReady(); err != nil {
		return GeoInfo{}, err
	}
	m.mu.RLock()
	svc := m.svc
	m.mu.RUnlock()
	if svc == nil {
		return GeoInfo{}, errors.New("本地 ip2region 数据尚未就绪")
	}
	region, err := svc.Search(addr.String())
	if err != nil {
		return GeoInfo{}, fmt.Errorf("ip2region 查询失败: %w", err)
	}
	return parseRegion(region)
}

// loadServiceLocked 按当前数据文件重建查询服务, 调用方需持有 opMu
func (m *GeoManager) loadServiceLocked() error {
	v4Path, v6Path := m.v4Path(), m.v6Path()
	v4Size, v4OK := fileSize(v4Path)
	v6Size, v6OK := fileSize(v6Path)
	if !v4OK && !v6OK {
		return m.markLoadFailed(errors.New("本地 ip2region 数据文件不存在"))
	}

	var v4Config, v6Config *service.Config
	var err error
	if v4OK {
		v4Config, err = service.NewV4Config(service.VIndexCache, v4Path, ip2regionSearchers)
		if err != nil {
			return m.markLoadFailed(fmt.Errorf("加载 IPv4 数据(%d 字节)失败: %w", v4Size, err))
		}
	}
	if v6OK {
		v6Config, err = service.NewV6Config(service.VIndexCache, v6Path, ip2regionSearchers)
		if err != nil {
			return m.markLoadFailed(fmt.Errorf("加载 IPv6 数据(%d 字节)失败: %w", v6Size, err))
		}
	}

	svc, err := service.NewIp2Region(v4Config, v6Config)
	if err != nil {
		return m.markLoadFailed(fmt.Errorf("初始化 ip2region 查询服务失败: %w", err))
	}

	m.mu.Lock()
	old := m.svc
	m.svc = svc
	m.tried = true
	m.loadErr = ""
	m.lastError = ""
	m.mu.Unlock()

	if old != nil {
		old.Close()
	}
	return nil
}

func (m *GeoManager) markLoadFailed(err error) error {
	m.mu.Lock()
	m.tried = true
	m.loadErr = err.Error()
	m.lastError = err.Error()
	m.mu.Unlock()
	return err
}

// UpdateIfNeeded 检查远端数据文件大小, 与本地不一致或本地缺失时下载并重新加载
func (m *GeoManager) UpdateIfNeeded(ctx context.Context) error {
	return m.update(ctx, false)
}

// ForceUpdate 忽略大小对比, 强制重新下载数据文件
func (m *GeoManager) ForceUpdate(ctx context.Context) error {
	return m.update(ctx, true)
}

func (m *GeoManager) update(ctx context.Context, force bool) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	if m.downloading {
		m.mu.Unlock()
		return errors.New("正在检查或下载 ip2region 数据, 请稍候")
	}
	m.downloading = true
	m.lastCheck = time.Now()
	m.lastError = ""
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.downloading = false
		m.mu.Unlock()
	}()

	changed, err := m.syncFiles(ctx, force)
	if changed {
		if loadErr := m.loadServiceLocked(); loadErr != nil {
			if err == nil {
				err = loadErr
			}
			glog.Warn("加载 ip2region 数据失败: %v", loadErr)
		}
	}
	if err == nil {
		m.mu.Lock()
		if changed {
			m.lastUpdate = time.Now()
		}
		m.lastError = ""
		m.mu.Unlock()
	} else {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		glog.Warn("ip2region 数据更新失败: %v", err)
	}
	return err
}

// syncFiles 按需下载 IPv4/IPv6 数据文件, 返回是否有文件被更新
func (m *GeoManager) syncFiles(ctx context.Context, force bool) (bool, error) {
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return false, fmt.Errorf("创建 ip2region 数据目录失败: %w", err)
	}

	changed := false
	var firstErr error
	files := []struct {
		name string
		urls []string
		path string
	}{
		{"IPv4", geoURLs(m.v4URL, m.v4Mirrors), m.v4Path()},
		{"IPv6", geoURLs(m.v6URL, m.v6Mirrors), m.v6Path()},
	}

	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return changed, err
		}
		urls := f.urls
		localSize, exists := fileSize(f.path)
		if exists && !force {
			remote, err := m.remoteSizeOf(ctx, urls)
			if err != nil {
				glog.Warn("检查 ip2region %s 数据大小失败: %v", f.name, err)
				if firstErr == nil {
					firstErr = fmt.Errorf("检查 %s 数据大小失败: %w", f.name, err)
				}
				continue
			}
			if remote == localSize {
				glog.Info("ip2region %s 数据无需更新(远端 %d 字节)", f.name, remote)
				continue
			}
			glog.Info("ip2region %s 数据大小变化: 本地 %d 字节, 远端 %d 字节, 开始下载", f.name, localSize, remote)
		}

		// 需要下载时才探测各数据源的速度, 选最快的地址下载
		size, err := m.downloadAny(ctx, f.name, sourceURLs(m.rankSources(ctx, urls)), f.path)
		if err != nil {
			glog.Warn("下载 ip2region %s 数据失败: %v", f.name, err)
			if firstErr == nil {
				firstErr = fmt.Errorf("下载 %s 数据失败: %w", f.name, err)
			}
			continue
		}
		changed = true
		glog.Info("ip2region %s 数据已更新: %s (%d 字节)", f.name, f.path, size)
	}
	return changed, firstErr
}

// geoURLs 返回主地址与镜像地址的组合(去掉空值与重复项)
func geoURLs(primary string, mirrors []string) []string {
	all := make([]string, 0, 1+len(mirrors))
	all = append(all, primary)
	all = append(all, mirrors...)
	out := make([]string, 0, len(all))
	seen := make(map[string]bool, len(all))
	for _, u := range all {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// geoSource 是一个数据源的探测结果
type geoSource struct {
	url   string
	size  int64   // 远端文件大小, 未知为 0
	speed float64 // 探测到的下载速度(字节/秒), 未知为 0
}

// rankSources 并发探测各数据源, 返回按优先级排序的探测结果:
// 主地址速度足够时保持主地址优先(数据来源稳定), 否则速度快的优先, 探测失败(速度 0)的排在最后
func (m *GeoManager) rankSources(ctx context.Context, urls []string) []geoSource {
	sources := make([]geoSource, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		sources[i].url = u
		wg.Add(1)
		go func(i int, u string) {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(ctx, ip2regionProbeTimeout)
			defer cancel()
			sources[i].size, sources[i].speed = probeSource(probeCtx, m.client, u)
		}(i, u)
	}
	wg.Wait()

	if len(sources) > 1 {
		if primary := sources[0]; primary.size <= 0 || primary.speed < ip2regionPrimaryMinSpeed {
			sort.SliceStable(sources, func(i, j int) bool { return sources[i].speed > sources[j].speed })
		}
	}
	return sources
}

// probeSource 用少量数据探测数据源的速度与远端文件大小, 失败时返回 0, 0
func probeSource(ctx context.Context, client *http.Client, u string) (int64, float64) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, 0
	}
	req.Header.Set("Range", "bytes=0-"+strconv.Itoa(ip2regionProbeBytes-1))
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return 0, 0
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, ip2regionProbeBytes))
	elapsed := time.Since(start).Seconds()

	size := parseContentRangeTotal(resp.Header.Get("Content-Range"))
	if size <= 0 && resp.ContentLength > 0 {
		size = resp.ContentLength
	}
	speed := 0.0
	if n > 0 && elapsed > 0 {
		speed = float64(n) / elapsed
	}
	return size, speed
}

func sourceURLs(sources []geoSource) []string {
	out := make([]string, len(sources))
	for i, s := range sources {
		out[i] = s.url
	}
	return out
}

// remoteSizeOf 依次询问各数据源的远端大小, 返回第一个可用的结果
func (m *GeoManager) remoteSizeOf(ctx context.Context, urls []string) (int64, error) {
	var firstErr error
	for _, u := range urls {
		sizeCtx, cancel := context.WithTimeout(ctx, ip2regionSizeTimeout)
		size, err := remoteSize(sizeCtx, m.client, u)
		cancel()
		if err == nil && size > 0 {
			return size, nil
		}
		if firstErr == nil {
			if err != nil {
				firstErr = err
			} else {
				firstErr = errors.New("无法获取远端文件大小")
			}
		}
	}
	if firstErr == nil {
		firstErr = errors.New("没有可用的数据源")
	}
	return 0, firstErr
}

// downloadAny 按优先级依次尝试各数据源, 直到某个地址下载成功
func (m *GeoManager) downloadAny(ctx context.Context, name string, urls []string, dst string) (int64, error) {
	var firstErr error
	for _, u := range urls {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		glog.Info("开始下载 ip2region %s 数据: %s", name, u)
		size, err := downloadFile(ctx, m.client, u, dst, m.verifyFile)
		if err == nil {
			return size, nil
		}
		glog.Warn("从 %s 下载 ip2region %s 数据失败: %v", u, name, err)
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("没有可用的数据源")
	}
	return 0, firstErr
}

// runDaily 每天凌晨 3 点检查一次数据更新, 仅在选择了本地判断时执行
func (m *GeoManager) runDaily(ctx context.Context, mode func() string) {
	for {
		now := time.Now()
		next := time.Date(now.Year(), now.Month(), now.Day(), ip2regionUpdateHour, 0, 0, 0, now.Location())
		if !next.After(now) {
			next = next.Add(24 * time.Hour)
		}
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if mode != nil && mode() != store.GeoModeLocal {
			continue
		}
		glog.Info("开始每日 ip2region 数据更新检查")
		_ = m.UpdateIfNeeded(ctx)
	}
}

// parseRegion 把 ip2region 返回的 "国家|省份|城市|运营商|国家代码" 解析为归属地
func parseRegion(region string) (GeoInfo, error) {
	region = strings.TrimSpace(region)
	if region == "" {
		return GeoInfo{}, errors.New("ip2region 未找到该 IP 的归属地")
	}
	parts := strings.Split(region, "|")
	field := func(i int) string {
		if i >= len(parts) {
			return ""
		}
		v := strings.TrimSpace(parts[i])
		if v == "0" {
			return ""
		}
		return v
	}
	info := GeoInfo{
		Country:  field(0),
		Province: field(1),
		City:     field(2),
		ISP:      field(3),
	}
	if info.Country == "" && info.Province == "" && info.City == "" {
		return info, errors.New("ip2region 未找到该 IP 的归属地")
	}
	return info, nil
}

// fileSize 返回普通文件的大小; 不存在、目录或空文件按不存在处理
func fileSize(path string) (int64, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() <= 0 {
		return 0, false
	}
	return info.Size(), true
}

// remoteSize 获取远端文件大小, 优先 HEAD, 不支持时回退到 Range 请求
func remoteSize(ctx context.Context, client *http.Client, u string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return 0, err
	}
	if resp, err := client.Do(req); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && resp.ContentLength > 0 {
			return resp.ContentLength, nil
		}
	}

	req, err = http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Range", "bytes=0-0")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return 0, fmt.Errorf("HTTP 状态码 %d", resp.StatusCode)
	}
	if total := parseContentRangeTotal(resp.Header.Get("Content-Range")); total > 0 {
		return total, nil
	}
	if resp.ContentLength > 0 {
		return resp.ContentLength, nil
	}
	return 0, errors.New("无法获取远端文件大小")
}

// parseContentRangeTotal 从 "bytes 0-0/12345" 中解析文件总大小
func parseContentRangeTotal(v string) int64 {
	i := strings.LastIndex(v, "/")
	if i < 0 {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v[i+1:]), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// downloadFile 下载到临时文件, 校验通过后原子替换目标文件.
// 不限制总时长, 但超过 ip2regionStallTimeout 没有收到数据会中止本次下载.
func downloadFile(ctx context.Context, client *http.Client, u, dst string, verify func(string) error) (int64, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP 状态码 %d", resp.StatusCode)
	}

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, err
	}
	tmp := dst + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}

	var stalled atomic.Bool
	timer := time.AfterFunc(ip2regionStallTimeout, func() {
		stalled.Store(true)
		cancel()
	})
	reader := &stallReader{r: resp.Body, timer: timer, timeout: ip2regionStallTimeout}
	n, copyErr := io.Copy(f, reader)
	timer.Stop()

	if copyErr == nil {
		copyErr = f.Sync()
	}
	if closeErr := f.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		_ = os.Remove(tmp)
		if stalled.Load() {
			return 0, fmt.Errorf("下载超时: 超过 %s 没有收到数据", ip2regionStallTimeout)
		}
		return 0, copyErr
	}
	if n == 0 {
		_ = os.Remove(tmp)
		return 0, errors.New("下载内容为空")
	}
	if resp.ContentLength > 0 && n != resp.ContentLength {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("下载不完整: 收到 %d 字节, 预期 %d 字节", n, resp.ContentLength)
	}
	if verify != nil {
		if err := verify(tmp); err != nil {
			_ = os.Remove(tmp)
			return 0, fmt.Errorf("数据文件校验失败: %w", err)
		}
	}

	// Windows 下 rename 不能覆盖已存在文件: 先把旧文件改名备份, 失败时再恢复
	backup := dst + ".old"
	_ = os.Remove(backup)
	if _, statErr := os.Stat(dst); statErr == nil {
		if err := os.Rename(dst, backup); err != nil {
			_ = os.Remove(tmp)
			return 0, err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Rename(backup, dst)
		_ = os.Remove(tmp)
		return 0, err
	}
	_ = os.Remove(backup)
	return n, nil
}

// stallReader 在每次收到数据后重置停滞计时器
type stallReader struct {
	r       io.Reader
	timer   *time.Timer
	timeout time.Duration
}

func (s *stallReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.timer.Reset(s.timeout)
	}
	return n, err
}

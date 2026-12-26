package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/zngw/pff/internal/version"
)

// Version 当前程序版本, 由编译参数注入:
//
//	go build -ldflags "-X main.version=v1.0.0"
//
// 未注入时为 dev, 此时无法比较版本, 不会提示更新.
var Version = "dev"

const (
	githubRepo     = "zngw/pff"
	githubHome     = "https://github.com/" + githubRepo
	githubReleases = githubHome + "/releases"

	// updateOKCacheTTL 检查成功后的缓存时间
	updateOKCacheTTL = time.Hour
	// updateErrCacheTTL 检查失败后的缓存时间, 避免网络异常时频繁重试
	updateErrCacheTTL = 10 * time.Minute
	// updateHTTPTimeout 单次请求超时
	updateHTTPTimeout = 8 * time.Second
	// updateMaxBody 读取响应体的上限
	updateMaxBody = 1 << 20
)

// GitHub 接口地址, 单独定义为变量便于测试替换
var (
	githubLatestAPI = "https://api.github.com/repos/" + githubRepo + "/releases/latest"
	githubLatestURL = githubReleases + "/latest"
)

// UpdateInfo 版本检查结果
type UpdateInfo struct {
	Current   string `json:"current"`
	Latest    string `json:"latest,omitempty"`
	URL       string `json:"url,omitempty"`
	HasUpdate bool   `json:"hasUpdate"`
	Error     string `json:"error,omitempty"`
}

// githubRelease GitHub releases API 的响应中需要的字段
type githubRelease struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
}

var (
	updateMu   sync.Mutex
	updateInfo UpdateInfo
	updateAt   time.Time
	updateDone bool
)

// resetUpdateCache 清空版本检查缓存
func resetUpdateCache() {
	updateMu.Lock()
	defer updateMu.Unlock()
	updateInfo = UpdateInfo{}
	updateAt = time.Time{}
	updateDone = false
}

// handleVersion 返回当前版本与最新版本, 页面加载后由前端异步调用.
// 无需登录: 只返回版本信息, 且带缓存, 不会频繁访问 GitHub.
func handleVersion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(getUpdateInfo(Version))
}

// getUpdateInfo 返回版本检查结果, 必要时访问 GitHub
func getUpdateInfo(current string) UpdateInfo {
	updateMu.Lock()
	defer updateMu.Unlock()

	if updateDone {
		ttl := updateOKCacheTTL
		if updateInfo.Error != "" {
			ttl = updateErrCacheTTL
		}
		if time.Since(updateAt) < ttl {
			info := updateInfo
			info.Current = current
			return info
		}
	}

	info := UpdateInfo{Current: current}
	latest, page, err := fetchLatestRelease()
	if err != nil {
		info.Error = err.Error()
	} else {
		info = buildUpdateInfo(current, latest, page)
	}

	updateInfo, updateAt, updateDone = info, time.Now(), true
	return info
}

// buildUpdateInfo 根据本地与远端版本号生成检查结果
func buildUpdateInfo(current, latest, page string) UpdateInfo {
	info := UpdateInfo{
		Current:   current,
		Latest:    latest,
		URL:       page,
		HasUpdate: version.IsNewerVersion(current, latest),
	}
	if info.URL == "" {
		info.URL = githubReleases
	}
	return info
}

// fetchLatestRelease 获取最新正式版本的 tag 与发布页地址
//
// 优先使用 GitHub API, 失败后回退到 releases/latest 的跳转地址.
func fetchLatestRelease() (tag, page string, err error) {
	client := &http.Client{Timeout: updateHTTPTimeout}

	tag, page, apiErr := fetchLatestFromAPI(client)
	if apiErr == nil {
		return tag, page, nil
	}
	tag, page, redirectErr := fetchLatestFromRedirect(client)
	if redirectErr == nil {
		return tag, page, nil
	}
	return "", "", fmt.Errorf("%v; %v", apiErr, redirectErr)
}

// fetchLatestFromAPI 通过 GitHub API 获取最新版本
func fetchLatestFromAPI(client *http.Client) (tag string, page string, err error) {
	req, err := http.NewRequest(http.MethodGet, githubLatestAPI, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", userAgent())

	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("GitHub API: %s", resp.Status)
	}

	var release githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, updateMaxBody)).Decode(&release); err != nil {
		return "", "", err
	}
	tag = strings.TrimSpace(release.TagName)
	if tag == "" {
		return "", "", errors.New("GitHub API: empty tag_name")
	}
	page = strings.TrimSpace(release.HTMLURL)
	if page == "" {
		page = releasePage(tag)
	}
	return tag, page, nil
}

// fetchLatestFromRedirect 通过 releases/latest 的 302 跳转获取最新版本
//
// 部分网络下 api.github.com 不可用, 但 github.com 的跳转仍可访问.
func fetchLatestFromRedirect(client *http.Client) (tag string, page string, err error) {
	req, err := http.NewRequest(http.MethodGet, githubLatestURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", userAgent())

	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := noRedirect.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusMovedPermanently {
		return "", "", fmt.Errorf("releases/latest: %s", resp.Status)
	}

	tag = parseReleaseTag(resp.Header.Get("Location"))
	if tag == "" {
		return "", "", errors.New("releases/latest: tag not found")
	}
	return tag, releasePage(tag), nil
}

// parseReleaseTag 从 releases/tag 地址中解析版本号
func parseReleaseTag(location string) string {
	u, err := url.Parse(strings.TrimSpace(location))
	if err != nil {
		return ""
	}
	const marker = "/releases/tag/"
	path := strings.TrimRight(u.Path, "/")
	i := strings.LastIndex(path, marker)
	if i < 0 {
		return ""
	}
	tag := path[i+len(marker):]
	if tag == "" || strings.Contains(tag, "/") {
		return ""
	}
	if decoded, err := url.PathUnescape(tag); err == nil {
		tag = decoded
	}
	return tag
}

// releasePage 生成指定 tag 的发布页地址
func releasePage(tag string) string {
	return githubReleases + "/tag/" + url.PathEscape(tag)
}

// userAgent GitHub API 要求请求携带 User-Agent
func userAgent() string {
	return "pff/" + Version
}

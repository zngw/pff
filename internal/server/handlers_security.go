package server

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/zngw/pff/internal/security"
	"github.com/zngw/pff/internal/store"
)

// SecurityPage 是安全规则页面的渲染数据
type SecurityPage struct {
	Active      string
	Rules       []store.SecurityRule
	Tags        []string
	SelectedTag string
	Edit        *store.SecurityRule
	EditTags    string
	GeoMode     string
	GeoStatus   *security.GeoStatus
	Error       string
	Message     string
}

func redirectSecurity(w http.ResponseWriter, r *http.Request, tag, errMsg, msg string) {
	q := url.Values{}
	if tag != "" {
		q.Set("tag", tag)
	}
	if errMsg != "" {
		q.Set("error", errMsg)
	}
	if msg != "" {
		q.Set("msg", msg)
	}
	target := "/security"
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// ruleTagsOf 收集所有安全规则标签(去重排序), 供筛选与转发下拉框使用
func ruleTagsOf(data store.StoreData) []string {
	seen := map[string]bool{}
	var tags []string
	for _, rule := range data.Rules {
		for _, tag := range rule.Tags {
			if tag != "" && !seen[tag] {
				seen[tag] = true
				tags = append(tags, tag)
			}
		}
	}
	sort.Strings(tags)
	return tags
}

func (a *App) handleSecurity(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tag := q.Get("tag")
	s := a.currentStore()
	if s == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	data := s.Snapshot()

	var list []store.SecurityRule
	for _, rule := range data.Rules {
		if tag != "" && !rule.HasTag(tag) {
			continue
		}
		list = append(list, rule)
	}

	var edit *store.SecurityRule
	editTags := ""
	if id := q.Get("edit"); id != "" {
		for i := range data.Rules {
			if data.Rules[i].ID == id {
				rule := data.Rules[i]
				edit = &rule
				editTags = strings.Join(rule.Tags, ", ")
				break
			}
		}
	}

	// 本地 ip2region 数据状态: 未初始化(如测试环境)时页面不展示状态行
	var geoStatus *security.GeoStatus
	if mgr := security.CurrentGeoManager(); mgr != nil {
		st := mgr.Status()
		geoStatus = &st
	}

	a.render(w, "security", "layout", SecurityPage{
		Active:      "security",
		Rules:       list,
		Tags:        ruleTagsOf(data),
		SelectedTag: tag,
		Edit:        edit,
		EditTags:    editTags,
		GeoMode:     store.NormalizeGeoMode(data.GeoMode),
		GeoStatus:   geoStatus,
		Error:       q.Get("error"),
		Message:     q.Get("msg"),
	})
}

// parseSecurityRuleForm 解析并校验安全规则表单
func parseSecurityRuleForm(r *http.Request) (store.SecurityRule, string) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		return store.SecurityRule{}, "请填写规则名称"
	}
	if len([]rune(name)) > 100 {
		return store.SecurityRule{}, "规则名称不能超过 100 个字符"
	}
	action := strings.TrimSpace(r.FormValue("action"))
	switch action {
	case store.RuleAllow, store.RuleDeny, store.RuleLimit:
	default:
		return store.SecurityRule{}, "动作只能是允许、拒绝或限频"
	}
	source := strings.TrimSpace(r.FormValue("source"))

	rule := store.SecurityRule{
		ID:     strings.TrimSpace(r.FormValue("id")),
		Name:   name,
		Action: action,
		Source: source,
		Tags:   store.ParseTags(r.FormValue("tag")),
	}

	switch source {
	case store.SourceIPv4, store.SourceIPv6:
		cidr, errMsg := normalizeCIDR(r.FormValue("cidr"), source)
		if errMsg != "" {
			return store.SecurityRule{}, errMsg
		}
		rule.CIDR = cidr
	case store.SourceRegion:
		rule.Country = strings.TrimSpace(r.FormValue("country"))
		rule.Province = strings.TrimSpace(r.FormValue("province"))
		rule.City = strings.TrimSpace(r.FormValue("city"))
		if rule.Country == "" && rule.Province == "" && rule.City == "" {
			return store.SecurityRule{}, "区域规则至少要填写国家、省份或城市中的一项"
		}
		for _, field := range []string{rule.Country, rule.Province, rule.City} {
			if len([]rune(field)) > 64 {
				return store.SecurityRule{}, "区域名称不能超过 64 个字符"
			}
		}
	default:
		return store.SecurityRule{}, "访问来源只能是 IPv4、IPv6 或区域"
	}

	if action == store.RuleLimit {
		rate, err := strconv.Atoi(strings.TrimSpace(r.FormValue("rate")))
		if err != nil || rate < 1 || rate > 1000000 {
			return store.SecurityRule{}, "限频次数必须是 1-1000000 的整数"
		}
		unit := strings.TrimSpace(r.FormValue("rate_unit"))
		switch unit {
		case store.RateSecond, store.RateMinute, store.RateHour:
		default:
			return store.SecurityRule{}, "频率单位只能是次/秒、次/分钟或次/小时"
		}
		rule.Rate = rate
		rule.RateUnit = unit
	}

	return rule, ""
}

// normalizeCIDR 校验并规范化网段; 未写掩码的单 IP 自动补 /32 或 /128
func normalizeCIDR(raw, source string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "请填写 IP 网段, 如 0.0.0.0/0"
	}
	if len(raw) > 64 {
		return "", "IP 网段过长"
	}
	if !strings.Contains(raw, "/") {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return "", "IP 网段格式不正确: " + err.Error()
		}
		if source == store.SourceIPv4 && !addr.Is4() {
			return "", "IPv4 规则只能填写 IPv4 地址或网段"
		}
		if source == store.SourceIPv6 && addr.Is4() {
			return "", "IPv6 规则只能填写 IPv6 地址或网段"
		}
		if source == store.SourceIPv6 {
			raw = addr.String() + "/128"
		} else {
			raw = addr.String() + "/32"
		}
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", "IP 网段格式不正确: " + err.Error()
	}
	if source == store.SourceIPv4 && !p.Addr().Is4() {
		return "", "IPv4 规则只能填写 IPv4 地址或网段"
	}
	if source == store.SourceIPv6 && !p.Addr().Is6() {
		return "", "IPv6 规则只能填写 IPv6 地址或网段"
	}
	return p.Masked().String(), ""
}

func (a *App) handleSecuritySave(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	tag := r.FormValue("tag_filter")
	rule, errMsg := parseSecurityRuleForm(r)
	if errMsg != "" {
		redirectSecurity(w, r, tag, errMsg, "")
		return
	}
	s := a.currentStore()
	if s == nil {
		redirectSecurity(w, r, tag, "会话已失效，请重新登录", "")
		return
	}
	isNew := rule.ID == ""
	if isNew {
		rule.ID = store.NewID()
	}
	s.UpsertRule(rule)
	if err := s.Save(); err != nil {
		redirectSecurity(w, r, tag, "保存失败: "+err.Error(), "")
		return
	}
	if isNew {
		redirectSecurity(w, r, tag, "", "已添加规则「"+rule.Name+"」")
	} else {
		redirectSecurity(w, r, tag, "", "已保存规则「"+rule.Name+"」")
	}
}

func (a *App) handleSecurityDelete(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	tag := r.FormValue("tag_filter")
	s := a.currentStore()
	if s == nil {
		redirectSecurity(w, r, tag, "会话已失效，请重新登录", "")
		return
	}
	name := ""
	if rule, ok := s.GetRule(id); ok {
		name = rule.Name
	}
	if !s.DeleteRule(id) {
		redirectSecurity(w, r, tag, "未找到该规则", "")
		return
	}
	if err := s.Save(); err != nil {
		redirectSecurity(w, r, tag, "保存失败: "+err.Error(), "")
		return
	}
	redirectSecurity(w, r, tag, "", "已删除规则「"+name+"」")
}

func (a *App) handleSecurityMove(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	tag := r.FormValue("tag_filter")
	delta := 1
	if r.FormValue("dir") == "up" {
		delta = -1
	}
	s := a.currentStore()
	if s == nil {
		redirectSecurity(w, r, tag, "会话已失效，请重新登录", "")
		return
	}
	if !s.MoveRule(id, delta) {
		redirectSecurity(w, r, tag, "", "")
		return
	}
	if err := s.Save(); err != nil {
		redirectSecurity(w, r, tag, "保存失败: "+err.Error(), "")
		return
	}
	redirectSecurity(w, r, tag, "", "")
}

// handleSecurityGeoSave 保存区域规则的归属地查询方式(在线接口 / 本地 ip2region)
func (a *App) handleSecurityGeoSave(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	tag := r.FormValue("tag_filter")
	mode := strings.TrimSpace(r.FormValue("geo_mode"))
	if mode != store.GeoModeOnline && mode != store.GeoModeLocal {
		redirectSecurity(w, r, tag, "归属地查询方式不正确", "")
		return
	}
	s := a.currentStore()
	if s == nil {
		redirectSecurity(w, r, tag, "会话已失效，请重新登录", "")
		return
	}
	s.SetGeoMode(mode)
	if err := s.Save(); err != nil {
		redirectSecurity(w, r, tag, "保存失败: "+err.Error(), "")
		return
	}
	if mode == store.GeoModeOnline {
		redirectSecurity(w, r, tag, "", "已改为通过网络接口获取归属地")
		return
	}

	mgr := security.CurrentGeoManager()
	if mgr == nil {
		redirectSecurity(w, r, tag, "本地 ip2region 未初始化，请重启程序后重试", "")
		return
	}
	_ = mgr.Prepare()
	if !mgr.FilesReady() {
		go func() { _ = mgr.UpdateIfNeeded(context.Background()) }()
		redirectSecurity(w, r, tag, "", "已改为本地 ip2region 判断，正在后台下载数据文件，完成后刷新页面查看状态")
		return
	}
	redirectSecurity(w, r, tag, "", "已改为本地 ip2region 判断（数据文件已就绪）")
}

// handleSecurityGeoUpdate 手动检查一次 ip2region 数据更新(比较远端文件大小)
func (a *App) handleSecurityGeoUpdate(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	tag := r.FormValue("tag_filter")
	s := a.currentStore()
	if s == nil {
		redirectSecurity(w, r, tag, "会话已失效，请重新登录", "")
		return
	}
	if store.NormalizeGeoMode(s.Snapshot().GeoMode) != store.GeoModeLocal {
		redirectSecurity(w, r, tag, "请先选择「ip2region 本地判断」", "")
		return
	}
	mgr := security.CurrentGeoManager()
	if mgr == nil {
		redirectSecurity(w, r, tag, "本地 ip2region 未初始化，请重启程序后重试", "")
		return
	}
	go func() { _ = mgr.UpdateIfNeeded(context.Background()) }()
	redirectSecurity(w, r, tag, "", "已开始检查 ip2region 数据更新，完成后刷新页面查看状态")
}

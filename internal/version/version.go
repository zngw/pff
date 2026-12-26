// Package version 提供语义化版本号的解析与比较
package version

import (
	"strconv"
	"strings"
)

// semVersion 解析后的语义化版本号, 只保留比较所需的信息
type semVersion struct {
	core   [3]int
	pre    string
	hasPre bool
}

// parseSemVersion 解析形如 v1.2.3 / 1.2 / 1.2.3-beta.1+meta 的版本号
//
// 允许 1~3 段数字, 可带 v 前缀, 忽略 + 后的构建元数据.
func parseSemVersion(v string) (semVersion, bool) {
	var sv semVersion

	v = strings.TrimSpace(v)
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	if v == "" {
		return sv, false
	}
	// 忽略构建元数据
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}

	core := v
	if i := strings.IndexByte(v, '-'); i >= 0 {
		core = v[:i]
		pre := v[i+1:]
		if pre == "" {
			return sv, false
		}
		sv.pre, sv.hasPre = pre, true
	}
	if core == "" {
		return sv, false
	}

	parts := strings.Split(core, ".")
	if len(parts) > 3 {
		return sv, false
	}
	for i, part := range parts {
		if part == "" {
			return sv, false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return sv, false
		}
		sv.core[i] = n
	}
	return sv, true
}

// comparePre 比较两个预发布标识, 规则与语义化版本规范一致
func comparePre(a, b string) int {
	ap, bp := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		x, y := ap[i], bp[i]
		xn, xErr := strconv.Atoi(x)
		yn, yErr := strconv.Atoi(y)
		switch {
		case xErr == nil && yErr == nil:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		case xErr == nil:
			// 数字标识的优先级低于字母标识
			return -1
		case yErr == nil:
			return 1
		default:
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		}
	}
	switch {
	case len(ap) < len(bp):
		return -1
	case len(ap) > len(bp):
		return 1
	}
	return 0
}

// CompareVersion 比较两个版本号
//
// a < b 返回 -1, a == b 返回 0, a > b 返回 1.
// 任一版本号无法解析时返回 0, false.
func CompareVersion(a, b string) (int, bool) {
	av, ok := parseSemVersion(a)
	if !ok {
		return 0, false
	}
	bv, ok := parseSemVersion(b)
	if !ok {
		return 0, false
	}

	for i := 0; i < 3; i++ {
		if av.core[i] != bv.core[i] {
			if av.core[i] < bv.core[i] {
				return -1, true
			}
			return 1, true
		}
	}

	// 主版本号相同: 有预发布标识的版本更低
	switch {
	case !av.hasPre && !bv.hasPre:
		return 0, true
	case !av.hasPre:
		return 1, true
	case !bv.hasPre:
		return -1, true
	}
	return comparePre(av.pre, bv.pre), true
}

// IsNewerVersion 判断 latest 是否比 current 新
//
// 任一版本号非法(例如未注入的 dev)时返回 false, 避免误报升级.
func IsNewerVersion(current, latest string) bool {
	c, ok := CompareVersion(latest, current)
	return ok && c > 0
}

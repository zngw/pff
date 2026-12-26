package version

import "testing"

func TestCompareVersion(t *testing.T) {
	tests := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"v1.0.0", "v1.0.0", 0, true},
		{"1.0.0", "v1.0.0", 0, true},
		{"v1.0.0", "v1.0.1", -1, true},
		{"v1.2.0", "v1.10.0", -1, true},
		{"v2.0.0", "v1.9.9", 1, true},
		{"v1.0", "v1.0.0", 0, true},
		{"v1", "v1.0.0", 0, true},
		{"v1.0.0+build.5", "v1.0.0", 0, true},
		{"v1.0.0-beta", "v1.0.0", -1, true},
		{"v1.0.0", "v1.0.0-beta", 1, true},
		{"v1.0.0-alpha", "v1.0.0-beta", -1, true},
		{"v1.0.0-alpha.1", "v1.0.0-alpha", 1, true},
		{"v1.0.0-1", "v1.0.0-alpha", -1, true},
		{"v1.0.0-alpha.2", "v1.0.0-alpha.10", -1, true},
		{"DEV", "v1.0.0", 0, false},
		{"", "v1.0.0", 0, false},
		{"v1.0.0", "latest", 0, false},
		{"v1.0.0.0", "v1.0.0", 0, false},
		{"v1..0", "v1.0.0", 0, false},
		{"v1.0.0-", "v1.0.0", 0, false},
	}
	for _, tt := range tests {
		got, ok := CompareVersion(tt.a, tt.b)
		if ok != tt.ok || got != tt.want {
			t.Errorf("CompareVersion(%q, %q) = (%d, %v), want (%d, %v)", tt.a, tt.b, got, ok, tt.want, tt.ok)
		}
	}
}

func TestIsNewerVersion(t *testing.T) {
	tests := []struct {
		current, latest string
		want            bool
	}{
		{"v1.0.0", "v1.0.1", true},
		{"v1.0.0", "v1.0.0", false},
		{"v1.0.1", "v1.0.0", false},
		{"v1.0.0", "v1.1.0-rc.1", true},
		{"DEV", "v1.0.1", false},
		{"v1.0.0", "", false},
	}
	for _, tt := range tests {
		if got := IsNewerVersion(tt.current, tt.latest); got != tt.want {
			t.Errorf("IsNewerVersion(%q, %q) = %v, want %v", tt.current, tt.latest, got, tt.want)
		}
	}
}

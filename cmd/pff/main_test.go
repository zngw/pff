package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestBuildServiceConfig 安装服务时数据和日志应转成绝对路径, 并保留监听地址
func TestBuildServiceConfig(t *testing.T) {
	wd := t.TempDir()
	cfg, err := buildServiceConfig("127.0.0.1:8055", "pff.dat", "pff.log", wd)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Name != serviceName {
		t.Fatalf("服务名 = %q, want %q", cfg.Name, serviceName)
	}
	if cfg.WorkingDirectory != wd {
		t.Fatalf("工作目录 = %q, want %q", cfg.WorkingDirectory, wd)
	}
	got := strings.Join(cfg.Arguments, " ")
	wantData := filepath.Join(wd, "pff.dat")
	wantLog := filepath.Join(wd, "pff.log")
	for _, want := range []string{"-addr 127.0.0.1:8055", "-data " + wantData, "-log " + wantLog} {
		if !strings.Contains(got, want) {
			t.Fatalf("Arguments = %q, 缺少 %q", got, want)
		}
	}
}

// TestBuildServiceConfigConsoleLog console 表示输出到终端, 不能变成绝对路径
func TestBuildServiceConfigConsoleLog(t *testing.T) {
	wd := t.TempDir()
	cfg, err := buildServiceConfig(":8080", "data.dat", "console", wd)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(cfg.Arguments, " ")
	if !strings.Contains(got, "-log console") {
		t.Fatalf("Arguments = %q, console 应原样保留", got)
	}
}

func TestDisplayAddr(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:8055": "127.0.0.1:8055",
		"0.0.0.0:8055":   "127.0.0.1:8055",
		":8055":          "127.0.0.1:8055",
		"[::]:8055":      "127.0.0.1:8055",
		"[::1]:8055":     "[::1]:8055",
		"bad":            "bad",
	}
	for in, want := range cases {
		if got := displayAddr(in); got != want {
			t.Errorf("displayAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

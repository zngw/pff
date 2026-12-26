// Command pff 启动端口转发防火墙服务
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kardianos/service"
	glog "github.com/zngw/golib/log"

	"github.com/zngw/pff/internal/server"
)

// 系统服务名, 安装/卸载/重启都使用该名称
const serviceName = "pff"

// version 版本号, 编译时通过 -ldflags "-X main.version=v1.0.0" 注入
var version = "dev"

var (
	addr     = flag.String("addr", "127.0.0.1:8080", "HTTP 监听地址")
	dataPath = flag.String("data", "pff.dat", "加密数据文件路径")
	logPath  = flag.String("log", "pff.log", "访问日志文件路径, console 表示输出到终端")
	mode     = flag.String("s", "", "服务管理: install 安装, uninstall 卸载, restart 重启")
)

func main() {
	flag.Parse()
	server.Version = version

	switch *mode {
	case "":
		// 正常运行
	case "install":
		installService()
		return
	case "uninstall":
		uninstallService()
		return
	case "restart":
		restartService()
		return
	default:
		fmt.Printf("未知的 -s 参数: %s (支持 install|uninstall|restart)\n", *mode)
		return
	}

	glog.Init(glog.Option{LogPath: *logPath, LogLevel: "info", MaxDays: 30})
	// 写入一条启动记录, 保证没有转发连接时日志文件也会被创建
	glog.Info("访问日志已启动: %s", *logPath)

	if service.Interactive() {
		// 普通命令行方式运行
		runConsole()
		return
	}
	// 由系统服务管理器启动
	if err := getService().Run(); err != nil {
		log.Fatal(err)
	}
}

// runConsole 前台运行, 收到 Ctrl+C 或 SIGTERM 后优雅退出
func runConsole() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.Run(ctx, *addr, *dataPath); err != nil {
		log.Fatal(err)
	}
}

// program 把服务生命周期转换为运行上下文
type program struct {
	cancel context.CancelFunc
}

func (p *program) Start(s service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	go func() {
		if err := server.Run(ctx, *addr, *dataPath); err != nil {
			log.Printf("服务运行失败: %v", err)
			cancel()
		}
	}()
	return nil
}

func (p *program) Stop(s service.Service) error {
	if p.cancel != nil {
		p.cancel()
	}
	return nil
}

func getService() service.Service {
	cfg, err := currentServiceConfig()
	if err != nil {
		log.Fatalf("生成服务配置失败: %v", err)
	}
	s, err := service.New(&program{}, cfg)
	if err != nil {
		log.Fatalf("创建服务对象失败: %v", err)
	}
	return s
}

func currentServiceConfig() (*service.Config, error) {
	wd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	return buildServiceConfig(*addr, *dataPath, *logPath, wd)
}

// buildServiceConfig 生成安装到系统服务时的参数, 数据与日志使用绝对路径, 避免服务工作目录不同导致读写错误
func buildServiceConfig(addr, data, logFile, wd string) (*service.Config, error) {
	dataAbs := absFrom(wd, data)
	logAbs := logFile
	if logFile != "" && logFile != "console" {
		logAbs = absFrom(wd, logFile)
	}
	args := []string{"-addr", addr, "-data", dataAbs, "-log", logAbs}

	options := make(service.KeyValue)
	var depends []string
	switch service.ChosenSystem().String() {
	case "unix-systemv":
		options["SysvScript"] = sysvScript
	case "windows-service":
		// Windows 服务设为自动(延迟启动), 避免开机过早启动导致端口占用
		options["DelayedAutoStart"] = true
	default:
		// systemd 等待网络就绪
		depends = append(depends, "Requires=network.target", "After=network-online.target")
	}

	return &service.Config{
		Name:             serviceName,
		DisplayName:      serviceName,
		Description:      "端口转发防火墙 - 端口转发与防火墙 Web 管理工具",
		Arguments:        args,
		WorkingDirectory: wd,
		Dependencies:     depends,
		Option:           options,
	}, nil
}

func installService() {
	s := getService()
	if status, err := s.Status(); err == nil && status != service.StatusUnknown {
		fmt.Println("pff 服务已安装, 无需重复安装; 如需重装请先执行 -s uninstall")
		return
	}
	if err := s.Install(); err != nil {
		fmt.Printf("安装 pff 服务失败: %v\n", err)
		return
	}
	if err := s.Start(); err != nil {
		fmt.Printf("启动 pff 服务失败: %v\n", err)
		return
	}
	fmt.Printf("安装并启动 pff %s 服务成功, 请访问 http://%s\n", version, displayAddr(*addr))

	if service.ChosenSystem().String() == "unix-systemv" {
		if _, err := exec.Command("/etc/init.d/"+serviceName, "enable").Output(); err != nil {
			log.Println(err)
		}
		if _, err := exec.Command("/etc/init.d/"+serviceName, "start").Output(); err != nil {
			log.Println(err)
		}
	}
}

func uninstallService() {
	s := getService()
	if status, err := s.Status(); err != nil || status == service.StatusUnknown {
		fmt.Println("pff 服务未安装")
		return
	}
	_ = s.Stop()
	if service.ChosenSystem().String() == "unix-systemv" {
		if _, err := exec.Command("/etc/init.d/"+serviceName, "stop").Output(); err != nil {
			log.Println(err)
		}
	}
	if err := s.Uninstall(); err != nil {
		fmt.Printf("卸载 pff 服务失败: %v\n", err)
		return
	}
	fmt.Println("pff 服务卸载成功")
}

func restartService() {
	s := getService()
	status, err := s.Status()
	if err != nil {
		fmt.Println("pff 服务未安装, 请先执行 -s install")
		return
	}
	switch status {
	case service.StatusRunning:
		if err := s.Restart(); err != nil {
			fmt.Printf("重启 pff 服务失败: %v\n", err)
			return
		}
		fmt.Println("重启 pff 服务成功")
	case service.StatusStopped:
		if err := s.Start(); err != nil {
			fmt.Printf("启动 pff 服务失败: %v\n", err)
			return
		}
		fmt.Println("启动 pff 服务成功")
	default:
		fmt.Println("pff 服务当前状态未知, 未执行操作")
	}
}

// absFrom 把相对路径按服务的工作目录转成绝对路径
func absFrom(wd, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(wd, p)
}

// displayAddr 把 0.0.0.0:port 之类的监听地址转成浏览器可直接打开的地址
func displayAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + port
}

// sysvScript 供 OpenWrt 等使用 SysV init 的系统安装服务
const sysvScript = `#!/bin/sh /etc/rc.common
DESCRIPTION="{{.Description}}"
cmd="{{.Path}}{{range .Arguments}} {{.|cmd}}{{end}}"
name="pff"
pid_file="/var/run/$name.pid"
stdout_log="/var/log/$name.log"
stderr_log="/var/log/$name.err"
START=99
get_pid() {
    cat "$pid_file"
}
is_running() {
    [ -f "$pid_file" ] && cat /proc/$(get_pid)/stat > /dev/null 2>&1
}
start() {
	if is_running; then
		echo "Already started"
	else
		echo "Starting $name"
		{{if .WorkingDirectory}}cd '{{.WorkingDirectory}}'{{end}}
		$cmd >> "$stdout_log" 2>> "$stderr_log" &
		echo $! > "$pid_file"
		if ! is_running; then
			echo "Unable to start, see $stdout_log and $stderr_log"
			exit 1
		fi
	fi
}
stop() {
	if is_running; then
		echo -n "Stopping $name.."
		kill $(get_pid)
		for i in $(seq 1 10)
		do
			if ! is_running; then
				break
			fi
			echo -n "."
			sleep 1
		done
		echo
		if is_running; then
			echo "Not stopped; may still be shutting down or shutdown may have failed"
			exit 1
		else
			echo "Stopped"
			if [ -f "$pid_file" ]; then
				rm "$pid_file"
			fi
		fi
	else
		echo "Not running"
	fi
}
restart() {
	stop
	if is_running; then
		echo "Unable to stop, will not attempt to start"
		exit 1
	fi
	start
}
`

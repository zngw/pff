// Command pff 启动端口转发防火墙服务
package main

import (
	"flag"
	"log"

	glog "github.com/zngw/golib/log"

	"github.com/zngw/pff/internal/server"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP 监听地址")
	dataPath := flag.String("data", "pff.dat", "加密数据文件路径")
	logPath := flag.String("log", "pff.log", "访问日志文件路径, console 表示输出到终端")
	flag.Parse()

	glog.Init(glog.Option{LogPath: *logPath, LogLevel: "info", MaxDays: 30})
	// 写入一条启动记录, 保证没有转发连接时日志文件也会被创建
	glog.Info("访问日志已启动: %s", *logPath)

	if err := server.Run(*addr, *dataPath); err != nil {
		log.Fatal(err)
	}
}

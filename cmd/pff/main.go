// Command pff 启动端口转发防火墙服务
package main

import (
	"flag"
	"log"
	"os"

	glog "github.com/zngw/golib/log"

	"github.com/zngw/pff/internal/server"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP 监听地址")
	dataPath := flag.String("data", "pff.dat", "加密数据文件路径")
	logPath := flag.String("log", "pff.log", "访问日志文件路径, console 表示输出到终端")
	flag.Parse()

	glog.Init(glog.Option{LogPath: *logPath, LogLevel: "info", MaxDays: 30})

	path := *dataPath
	// 从旧版 ssht 升级时沿用原数据文件, 避免看起来像数据丢失
	if path == "pff.dat" && !fileExists(path) && fileExists("ssht.dat") {
		path = "ssht.dat"
		log.Printf("检测到旧数据文件 ssht.dat, 继续使用")
	}
	if err := server.Run(*addr, path); err != nil {
		log.Fatal(err)
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

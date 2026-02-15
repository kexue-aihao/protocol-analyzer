package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/google/gopacket/pcap"

	"protocol-analyzer/capture"
	"protocol-analyzer/flow"
	"protocol-analyzer/protocols"
	"protocol-analyzer/report"
)

const logFile = "log.txt"

var (
	logMu    sync.Mutex
	logFd    *os.File
	collector *report.Collector
)

func writeLog(line string) {
	logMu.Lock()
	defer logMu.Unlock()
	if logFd != nil {
		ts := time.Now().Format("2006-01-02 15:04:05")
		fmt.Fprintf(logFd, "[%s] %s\n", ts, line)
		logFd.Sync()
	}
}

func main() {
	iface := flag.String("i", "", "网卡名称 (如 eth0、ens33、any)")
	filter := flag.String("f", "tcp or udp", "BPF 过滤表达式，默认 tcp or udp")
	maxFlows := flag.Int("n", 10000, "最大跟踪连接数")
	listDevs := flag.Bool("l", false, "列出所有网卡后退出")
	flag.Parse()

	if *listDevs {
		listDevices()
		return
	}

	if *iface == "" {
		fmt.Fprintln(os.Stderr, "用法: protocol-analyzer -i <网卡> [-f <BPF>] [-n 最大流数]")
		fmt.Fprintln(os.Stderr, "  -l  列出网卡")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "示例:")
		fmt.Fprintln(os.Stderr, "  protocol-analyzer -l")
		fmt.Fprintln(os.Stderr, "  protocol-analyzer -i eth0")
		fmt.Fprintln(os.Stderr, "  sudo protocol-analyzer -i any")
		os.Exit(1)
	}

	// 在当前工作目录下创建/追加 log.txt
	baseDir, _ := os.Getwd()
	logPath, _ := filepath.Abs(logFile)
	fd, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatalf("无法创建日志文件 %s: %v", logPath, err)
	}
	logFd = fd
	defer logFd.Close()

	collector = report.NewCollector()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("收到退出信号，正在停止抓包并导出 CSV...")
		cancel()
	}()

	localIPs := getLocalIPs(*iface)

	cfg := capture.Config{
		Device:   *iface,
		Filter:   *filter,
		MaxFlows: *maxFlows,
		LocalIPs: localIPs,
		Ctx:      ctx,
		OnDetected: func(k flow.ConnKey, f *flow.TCPFlow, r *protocols.Result) {
			ts := time.Now().Format("2006-01-02 15:04:05")
			dir, inB, outB := calcDirection(localIPs, &k, f)
			traffic := inB + outB
			line := fmt.Sprintf("[TCP %s] %s %s (置信度 %d%%) 流入:%d 流出:%d %s",
				k.String(), dir, r.Protocol, r.Confidence, inB, outB, r.Detail)
			log.Println(line)
			writeLog(line)
			collector.Add(report.Record{
				Time:        ts,
				Type:        "TCP",
				SrcIP:       k.SrcIP.String(),
				SrcPort:     k.SrcPort,
				DstIP:       k.DstIP.String(),
				DstPort:     k.DstPort,
				Direction:   dir,
				InBytes:     inB,
				OutBytes:    outB,
				Protocol:    r.Protocol,
				Confidence:  r.Confidence,
				Detail:      r.Detail,
				DataTraffic: traffic,
			})
		},
		OnUDPDetected: func(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte, r *protocols.UDPResult) {
			ts := time.Now().Format("2006-01-02 15:04:05")
			traffic := len(payload)
			dir := "未知"
			inB, outB := 0, 0
			if isLocal(srcIP, localIPs) {
				dir = "流出"
				outB = traffic
			} else if isLocal(dstIP, localIPs) {
				dir = "流入"
				inB = traffic
			}
			connStr := fmt.Sprintf("%s:%d -> %s:%d", srcIP, srcPort, dstIP, dstPort)
			line := fmt.Sprintf("[UDP %s] %s %s (置信度 %d%%) 流量:%d字节 %s",
				connStr, dir, r.Protocol, r.Confidence, traffic, r.Detail)
			log.Println(line)
			writeLog(line)
			collector.Add(report.Record{
				Time:        ts,
				Type:        "UDP",
				SrcIP:       srcIP.String(),
				SrcPort:     srcPort,
				DstIP:       dstIP.String(),
				DstPort:     dstPort,
				Direction:   dir,
				InBytes:     inB,
				OutBytes:    outB,
				Protocol:    r.Protocol,
				Confidence:  r.Confidence,
				Detail:      r.Detail,
				DataTraffic: traffic,
			})
		},
	}

	log.Println("协议识别器已启动，按 Ctrl+C 退出并导出 CSV")
	log.Printf("网卡: %s，日志: %s", *iface, logPath)
	if err := capture.Capture(cfg); err != nil {
		log.Fatal(err)
	}

	// 导出 CSV
	written, err := collector.WriteCSV(baseDir)
	if err != nil {
		log.Printf("导出 CSV 失败: %v", err)
		return
	}
	if len(written) > 0 {
		log.Println("CSV 导出完成:")
		for _, p := range written {
			log.Printf("  - %s", p)
		}
	} else if len(collector.Records()) == 0 {
		log.Println("无检测记录，未生成 CSV 文件")
	}
}

// getLocalIPs 获取指定网卡或 any 的本机 IP 列表
func getLocalIPs(device string) []net.IP {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil
	}
	var ips []net.IP
	for _, d := range devs {
		if device != "any" && d.Name != device {
			continue
		}
		for _, a := range d.Addresses {
			if a.IP != nil && !a.IP.IsLoopback() {
				ips = append(ips, a.IP)
			}
		}
	}
	return ips
}

// isLocal 判断 IP 是否为本机
func isLocal(ip net.IP, localIPs []net.IP) bool {
	for _, local := range localIPs {
		if local != nil && ip.Equal(local) {
			return true
		}
	}
	return false
}

// calcDirection 根据本机 IP 和流计算方向、流入/流出字节数
func calcDirection(localIPs []net.IP, k *flow.ConnKey, f *flow.TCPFlow) (dir string, inBytes, outBytes int) {
	if f == nil {
		return "未知", 0, 0
	}
	// 流 Key 为首次包方向：Client=Key.SrcIP，Server=Key.DstIP
	// 若 Key.SrcIP 为本机，则本机为发起方（流出），OutBytes=ClientTotal, InBytes=ServerTotal
	if isLocal(f.Key.SrcIP, localIPs) {
		dir = "流出"
		outBytes = f.ClientTotalBytes
		inBytes = f.ServerTotalBytes
	} else if isLocal(f.Key.DstIP, localIPs) {
		dir = "流入"
		inBytes = f.ClientTotalBytes
		outBytes = f.ServerTotalBytes
	} else {
		dir = "转发"
		outBytes = f.ClientTotalBytes
		inBytes = f.ServerTotalBytes
	}
	return dir, inBytes, outBytes
}

func listDevices() {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		log.Fatal("枚举网卡失败:", err)
	}
	fmt.Println("可用网卡:")
	for i, d := range devs {
		fmt.Printf("  [%d] %s\n", i, d.Name)
		for _, a := range d.Addresses {
			fmt.Printf("      IP: %s\n", a.IP)
		}
	}
}

package report

import (
	"encoding/csv"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Record 单条检测记录
type Record struct {
	Time        string // 时间
	Type        string // TCP/UDP
	SrcIP       string
	SrcPort     uint16
	DstIP       string
	DstPort     uint16
	Direction   string // 流入/流出（相对本机视角）
	InBytes     int    // 流入本机字节数
	OutBytes    int    // 流出本机字节数
	Protocol    string
	Confidence  int
	Detail      string
	DataTraffic int // 本连接总数据流量（字节）= InBytes + OutBytes
}

// Collector 收集检测记录并导出 CSV
type Collector struct {
	mu      sync.Mutex
	records []Record
}

// NewCollector 创建收集器
func NewCollector() *Collector {
	return &Collector{records: make([]Record, 0)}
}

// Add 添加一条记录
func (c *Collector) Add(r Record) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, r)
}

// Records 获取所有记录（副本）
func (c *Collector) Records() []Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Record, len(c.records))
	copy(out, c.records)
	return out
}

// WriteCSV 导出为 CSV 文件：原文件 + 脱敏IP 文件各一份，返回生成的文件路径
func (c *Collector) WriteCSV(baseDir string) ([]string, error) {
	records := c.Records()
	if len(records) == 0 {
		return nil, nil
	}

	var written []string

	// 1. 检测明细表（原文件）
	detPath := filepath.Join(baseDir, "detections.csv")
	if err := writeDetectionsCSV(detPath, records); err != nil {
		return written, fmt.Errorf("写入检测明细失败: %w", err)
	}
	written = append(written, detPath)

	// 2. 检测明细表（脱敏）
	detAnonPath := filepath.Join(baseDir, "detections_anonymized.csv")
	anonRecords := anonymizeRecords(records)
	if err := writeDetectionsCSV(detAnonPath, anonRecords); err != nil {
		return written, fmt.Errorf("写入脱敏检测明细失败: %w", err)
	}
	written = append(written, detAnonPath)

	// 3. 统计汇总表（原文件）
	statPath := filepath.Join(baseDir, "statistics.csv")
	if err := writeStatisticsCSV(statPath, records); err != nil {
		return written, fmt.Errorf("写入统计汇总失败: %w", err)
	}
	written = append(written, statPath)

	// 4. 统计汇总表（脱敏，基于脱敏记录的统计内容与原文一致，输出一份供完整性）
	statAnonPath := filepath.Join(baseDir, "statistics_anonymized.csv")
	if err := writeStatisticsCSV(statAnonPath, anonRecords); err != nil {
		return written, fmt.Errorf("写入脱敏统计汇总失败: %w", err)
	}
	written = append(written, statAnonPath)

	return written, nil
}

// maskIP 脱敏 IP：IPv4 后两段掩为 x.x，IPv6 后四组掩为 x，域名保留格式掩去数字
func maskIP(ip string) string {
	if ip == "" {
		return ""
	}
	// 尝试解析为 IPv4
	if p := net.ParseIP(ip); p != nil {
		if p4 := p.To4(); p4 != nil {
			return fmt.Sprintf("%d.%d.x.x", p4[0], p4[1])
		}
		// IPv6: 统一脱敏
		return "[IPv6_masked]"
	}
	// 域名或 ip-172-31-15-216 等形式
	if strings.HasPrefix(ip, "ip-") {
		rest := strings.TrimPrefix(ip, "ip-")
		nums := strings.Split(rest, "-")
		for i := range nums {
			if _, err := strconv.Atoi(nums[i]); err == nil {
				nums[i] = "x"
			}
		}
		return "ip-" + strings.Join(nums, "-")
	}
	return "***"
}

// anonymizeRecords 返回脱敏后的记录副本
func anonymizeRecords(records []Record) []Record {
	out := make([]Record, len(records))
	for i, r := range records {
		out[i] = r
		out[i].SrcIP = maskIP(r.SrcIP)
		out[i].DstIP = maskIP(r.DstIP)
	}
	return out
}

func writeDetectionsCSV(path string, records []Record) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// UTF-8 BOM，便于 Excel 正确显示中文
	f.Write([]byte{0xEF, 0xBB, 0xBF})

	w := csv.NewWriter(f)
	defer w.Flush()

	// 表头
	header := []string{"时间", "类型", "方向", "源IP", "源端口", "目标IP", "目标端口", "协议", "置信度(%)", "流入(字节)", "流出(字节)", "总流量(字节)", "详情"}
	if err := w.Write(header); err != nil {
		return err
	}

	for _, r := range records {
		row := []string{
			r.Time,
			r.Type,
			r.Direction,
			r.SrcIP,
			strconv.Itoa(int(r.SrcPort)),
			r.DstIP,
			strconv.Itoa(int(r.DstPort)),
			r.Protocol,
			strconv.Itoa(r.Confidence),
			strconv.Itoa(r.InBytes),
			strconv.Itoa(r.OutBytes),
			strconv.Itoa(r.DataTraffic),
			r.Detail,
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	return nil
}

func writeStatisticsCSV(path string, records []Record) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	f.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(f)
	defer w.Flush()

	// 基础统计
	tcpCount, udpCount := 0, 0
	protocolCount := make(map[string]int)
	portCount := make(map[uint16]int)
	highConfCount := 0

	for _, r := range records {
		if r.Type == "TCP" {
			tcpCount++
		} else {
			udpCount++
		}
		protocolCount[r.Protocol]++
		portCount[r.DstPort]++
		if r.Confidence >= 70 {
			highConfCount++
		}
	}

	// 1. 总体统计
	w.Write([]string{"=== 总体统计 ==="})
	w.Write([]string{"统计项", "数值"})
	w.Write([]string{"TCP连接数", strconv.Itoa(tcpCount)})
	w.Write([]string{"UDP检测数", strconv.Itoa(udpCount)})
	w.Write([]string{"总检测数", strconv.Itoa(len(records))})
	w.Write([]string{"高置信度检测数(>=70%)", strconv.Itoa(highConfCount)})
	w.Write(nil)

	// 2. 协议统计
	w.Write([]string{"=== 协议统计 ==="})
	w.Write([]string{"协议", "数量", "占比"})
	type kv struct {
		k string
		v int
	}
	var protList []kv
	for k, v := range protocolCount {
		protList = append(protList, kv{k, v})
	}
	sort.Slice(protList, func(i, j int) bool { return protList[i].v > protList[j].v })
	total := len(records)
	for _, p := range protList {
		pct := ""
		if total > 0 {
			pct = fmt.Sprintf("%.1f%%", 100*float64(p.v)/float64(total))
		}
		w.Write([]string{p.k, strconv.Itoa(p.v), pct})
	}
	w.Write(nil)

	// 3. 端口统计（按出现次数排序）
	w.Write([]string{"=== 目标端口统计（按次数降序） ==="})
	w.Write([]string{"端口", "出现次数"})
	var portListSorted []struct {
		port  uint16
		count int
	}
	for port, cnt := range portCount {
		portListSorted = append(portListSorted, struct {
			port  uint16
			count int
		}{port, cnt})
	}
	sort.Slice(portListSorted, func(i, j int) bool {
		return portListSorted[i].count > portListSorted[j].count
	})
	topN := 50
	if len(portListSorted) < topN {
		topN = len(portListSorted)
	}
	for i := 0; i < topN; i++ {
		p := portListSorted[i]
		w.Write([]string{strconv.Itoa(int(p.port)), strconv.Itoa(p.count)})
	}
	w.Write(nil)

	// 4. 高置信度检测概要
	w.Write([]string{"=== 高置信度检测概要（>=70%） ==="})
	w.Write([]string{"说明：以下协议识别置信度较高，误判率低"})
	highConfProtocols := make(map[string]int)
	for _, r := range records {
		if r.Confidence >= 70 {
			highConfProtocols[r.Protocol]++
		}
	}
	w.Write([]string{"协议", "数量"})
	for _, p := range protList {
		if highConfProtocols[p.k] > 0 {
			w.Write([]string{p.k, strconv.Itoa(highConfProtocols[p.k])})
		}
	}
	w.Write(nil)

	// 5. 方向统计
	w.Write([]string{"=== 流量方向统计 ==="})
	w.Write([]string{"方向", "连接数"})
	dirCount := make(map[string]int)
	for _, r := range records {
		if r.Direction != "" {
			dirCount[r.Direction]++
		}
	}
	for _, d := range []string{"流出", "流入", "转发", "未知"} {
		if dirCount[d] > 0 {
			w.Write([]string{d, strconv.Itoa(dirCount[d])})
		}
	}
	w.Write(nil)

	// 6. 连接信息摘要（常见端口说明）
	w.Write([]string{"=== 常见端口说明 ==="})
	w.Write([]string{"端口", "常见用途"})
	w.Write([]string{"443", "HTTPS / Trojan-VLESS-VMess 常用"})
	w.Write([]string{"8443", "备用 HTTPS / 代理常用"})
	w.Write([]string{"10000", "Shadowsocks / 代理常用"})
	w.Write([]string{"3744", "Hysteria2 默认"})
	w.Write([]string{"53", "DNS（QUIC over DNS 可能被识别）"})
	w.Write([]string{"22", "SSH"})
	w.Write([]string{"33864", "Hysteria2/Tuic 等 QUIC 端口"})

	return nil
}

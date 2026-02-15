package flow

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// ConnKey 标识一个 TCP 连接
type ConnKey struct {
	SrcIP   net.IP
	SrcPort uint16
	DstIP   net.IP
	DstPort uint16
}

func (k ConnKey) String() string {
	return net.JoinHostPort(k.SrcIP.String(), fmtPort(k.SrcPort)) + " -> " +
		net.JoinHostPort(k.DstIP.String(), fmtPort(k.DstPort))
}

// RevConnKey 返回反向连接键 (dst->src)
func RevConnKey(k ConnKey) ConnKey {
	return ConnKey{SrcIP: k.DstIP, SrcPort: k.DstPort, DstIP: k.SrcIP, DstPort: k.SrcPort}
}

func fmtPort(p uint16) string {
	return fmt.Sprintf("%d", p)
}

// TCPFlow 单个 TCP 连接的状态
type TCPFlow struct {
	Key             ConnKey
	ClientBytes     []byte    // 客户端发送的首包数据（用于协议识别）
	ServerBytes     []byte    // 服务器响应的首包数据
	ClientTotalBytes int      // 客户端方向累计字节数（流出/流入统计）
	ServerTotalBytes int      // 服务器方向累计字节数
	ClientDone      bool
	ServerDone      bool
	FirstSeen       time.Time
}

// Tracker TCP 流跟踪器
type Tracker struct {
	mu    sync.RWMutex
	flows map[string]*TCPFlow
	max   int
}

// NewTracker 创建流跟踪器
func NewTracker(maxFlows int) *Tracker {
	if maxFlows <= 0 {
		maxFlows = 10000
	}
	return &Tracker{
		flows: make(map[string]*TCPFlow),
		max:   maxFlows,
	}
}

func (t *Tracker) keyStr(k ConnKey) string {
	return k.SrcIP.String() + ":" + fmtPort(k.SrcPort) + "->" + k.DstIP.String() + ":" + fmtPort(k.DstPort)
}

func (t *Tracker) revKey(k ConnKey) string {
	return k.DstIP.String() + ":" + fmtPort(k.DstPort) + "->" + k.SrcIP.String() + ":" + fmtPort(k.SrcPort)
}

// AddClientPayload 添加客户端发送的数据，返回是否已有足够数据可分析
func (t *Tracker) AddClientPayload(k ConnKey, payload []byte) (flow *TCPFlow, ready bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	sk := t.keyStr(k)
	rk := t.revKey(k)

	var f *TCPFlow
	if f = t.flows[sk]; f == nil {
		f = t.flows[rk]
	}
	if f == nil {
		if len(t.flows) >= t.max {
			t.evictOne()
		}
		f = &TCPFlow{Key: k, FirstSeen: time.Now()}
		t.flows[sk] = f
	}

	f.ClientBytes = append(f.ClientBytes, payload...)
	if len(f.ClientBytes) > 4096 {
		f.ClientBytes = f.ClientBytes[:4096]
	}
	f.ClientTotalBytes += len(payload)
	f.ClientDone = len(payload) == 0
	ready = len(f.ClientBytes) >= 16
	return f, ready
}

// AddServerPayload 添加服务器响应的数据
func (t *Tracker) AddServerPayload(k ConnKey, payload []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()

	sk := t.keyStr(k)
	rk := t.revKey(k)
	f := t.flows[sk]
	if f == nil {
		f = t.flows[rk]
	}
	if f != nil {
		f.ServerBytes = append(f.ServerBytes, payload...)
		if len(f.ServerBytes) > 512 {
			f.ServerBytes = f.ServerBytes[:512]
		}
		f.ServerTotalBytes += len(payload)
		f.ServerDone = len(payload) == 0
	}
}

// GetFlow 获取连接对应的流（不修改），用于判断方向
func (t *Tracker) GetFlow(k ConnKey) *TCPFlow {
	t.mu.RLock()
	defer t.mu.RUnlock()
	sk := t.keyStr(k)
	rk := t.revKey(k)
	if f := t.flows[sk]; f != nil {
		return f
	}
	return t.flows[rk]
}

// AddPayload 根据连接方向添加载荷：若已有反向流则作为服务器数据，否则作为客户端数据
// 返回 (flow, isClientDirection, ready)
func (t *Tracker) AddPayload(k ConnKey, payload []byte) (f *TCPFlow, isClient bool, ready bool) {
	revK := RevConnKey(k)
	existing := t.GetFlow(revK)
	if existing != nil {
		// 已有反向方向的流，当前包为服务器->客户端
		t.AddServerPayload(k, payload)
		return t.GetFlow(k), false, len(existing.ClientBytes) >= 16
	}
	f, ready = t.AddClientPayload(k, payload)
	return f, true, ready
}

func (t *Tracker) evictOne() {
	var oldest string
	var oldestT time.Time
	for k, v := range t.flows {
		if oldest == "" || v.FirstSeen.Before(oldestT) {
			oldest = k
			oldestT = v.FirstSeen
		}
	}
	delete(t.flows, oldest)
}

// GetAndRemove 获取流并移除（分析完成后清理）
func (t *Tracker) GetAndRemove(k ConnKey) *TCPFlow {
	t.mu.Lock()
	defer t.mu.Unlock()
	sk := t.keyStr(k)
	rk := t.revKey(k)
	f := t.flows[sk]
	if f == nil {
		f = t.flows[rk]
		if f != nil {
			delete(t.flows, rk)
			return f
		}
		return nil
	}
	delete(t.flows, sk)
	return f
}

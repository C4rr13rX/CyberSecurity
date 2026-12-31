package main

/*
#include <stdlib.h>
#include <jni.h>
static inline jstring makeString(JNIEnv *env, char *s) { return (*env)->NewStringUTF(env,s); }
*/
import "C"
import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type relay struct {
	ctx     context.Context
	cancel  context.CancelFunc
	stack   *stack.Stack
	events  chan string
	dropped atomic.Uint64
}

var mu sync.Mutex
var active *relay
var sequence atomic.Uint64
var zone atomic.Int32

//export Java_net_paranoid_mobile_Monitor_zoneIndex
func Java_net_paranoid_mobile_Monitor_zoneIndex(env *C.JNIEnv, obj C.jobject, index C.jint) {
	zone.Store(int32(index))
}

func (r *relay) HandleTCP(c adapter.TCPConn) { go r.forward(c, c.ID(), "tcp") }
func (r *relay) HandleUDP(c adapter.UDPConn) { go r.forward(c, c.ID(), "udp") }
func (r *relay) forward(in net.Conn, id *stack.TransportEndpointID, proto string) {
	defer in.Close()
	host := id.LocalAddress.String()
	if ix := zone.Load(); ix > 0 && net.ParseIP(host).To4() == nil && net.ParseIP(host).IsLinkLocalUnicast() {
		host += "%" + strconv.Itoa(int(ix))
	}
	dest := net.JoinHostPort(host, strconv.Itoa(int(id.LocalPort)))
	key := fmt.Sprintf("%d %s %s %d %s %d", sequence.Add(1), proto, id.RemoteAddress, id.RemotePort, id.LocalAddress, id.LocalPort)
	var up, down atomic.Int64
	emit := func(status string) {
		line := fmt.Sprintf("%d %s %s %d %d", time.Now().UnixMilli(), status, key, up.Load(), down.Load())
		select {
		case r.events <- line:
		default:
			r.dropped.Add(1)
		}
	}
	emit("open")
	dial := net.Dialer{Timeout: 15 * time.Second}
	out, err := dial.DialContext(r.ctx, proto, dest)
	if err != nil {
		emit("failed")
		return
	}
	defer out.Close()
	stop := context.AfterFunc(r.ctx, func() { out.Close(); in.Close() })
	defer stop()
	done := make(chan bool, 2)
	copyData := func(dst, src net.Conn, total *atomic.Int64) {
		defer func() { done <- dst == out }()
		buf := make([]byte, 65535)
		for {
			if proto == "udp" {
				deadline := time.Now().Add(90 * time.Second)
				in.SetDeadline(deadline)
				out.SetDeadline(deadline)
			}
			n, e := src.Read(buf)
			if n > 0 || e == nil {
				m, w := dst.Write(buf[:n])
				total.Add(int64(m))
				if w != nil || m != n {
					return
				}
			}
			if e != nil {
				return
			}
		}
	}
	go copyData(out, in, &up)
	go copyData(in, out, &down)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			emit("active")
		case outbound := <-done:
			if proto == "tcp" {
				if outbound {
					out.(*net.TCPConn).CloseWrite()
				} else if half, ok := in.(interface{ CloseWrite() error }); ok {
					half.CloseWrite()
				}
				select {
				case <-done:
				case <-time.After(15 * time.Second):
				}
			}
			emit("close")
			return
		}
	}
}

//export Java_net_paranoid_mobile_Monitor_begin
func Java_net_paranoid_mobile_Monitor_begin(env *C.JNIEnv, obj C.jobject, fd C.jint) C.jint {
	mu.Lock()
	defer mu.Unlock()
	if active != nil {
		return -1
	}
	dev, err := fdbased.Open(strconv.Itoa(int(fd)), 1500, 0)
	if err != nil {
		return -2
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &relay{ctx: ctx, cancel: cancel, events: make(chan string, 8192)}
	r.stack, err = core.CreateStack(&core.Config{LinkEndpoint: dev, TransportHandler: r})
	if err != nil {
		cancel()
		return -3
	}
	active = r
	return 0
}

//export Java_net_paranoid_mobile_Monitor_next
func Java_net_paranoid_mobile_Monitor_next(env *C.JNIEnv, obj C.jobject) C.jstring {
	mu.Lock()
	r := active
	mu.Unlock()
	if r == nil {
		return 0
	}
	var line string
	if lost := r.dropped.Swap(0); lost > 0 {
		line = fmt.Sprintf("lost %d", lost)
	} else {
		select {
		case line = <-r.events:
		case <-r.ctx.Done():
			return 0
		case <-time.After(300 * time.Millisecond):
			return 0
		}
	}
	s := C.CString(line)
	defer C.free(unsafe.Pointer(s))
	return C.makeString(env, s)
}

//export Java_net_paranoid_mobile_Monitor_end
func Java_net_paranoid_mobile_Monitor_end(env *C.JNIEnv, obj C.jobject) {
	mu.Lock()
	defer mu.Unlock()
	if active != nil {
		active.cancel()
		active.stack.Close()
		active = nil
	}
}
func main() {}

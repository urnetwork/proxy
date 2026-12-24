package proxy

// The tcp transport's frames are pooled message buffers (connect
// message_pool.go): send takes one, and the writer, or a drain once the
// transport has ended, returns it. The fixtures write to an in-memory conn.

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect/v2026"
)

// A client conn that notes whether each write is handed a pooled root still
// taken (connect.MessagePoolCheck), and keeps or discards what it is handed.
// With gate set, each write waits for a receive from it.
type ovpnTcpPoolTestConn struct {
	net.Conn
	gate      chan struct{}
	written   chan struct{}
	discard   bool
	stateLock sync.Mutex
	output    bytes.Buffer
	taken     int
	other     int
	closed    chan struct{}
	closeOnce sync.Once
}

func newOvpnTcpPoolTestConn() *ovpnTcpPoolTestConn {
	return &ovpnTcpPoolTestConn{
		written: make(chan struct{}, 4096),
		closed:  make(chan struct{}),
	}
}

func (self *ovpnTcpPoolTestConn) Write(p []byte) (int, error) {
	if self.gate != nil {
		<-self.gate
	}
	pooled, _ := connect.MessagePoolCheck(p)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if pooled {
			self.taken++
		} else {
			self.other++
		}
		if !self.discard {
			self.output.Write(p)
		}
	}()
	self.written <- struct{}{}
	return len(p), nil
}

func (self *ovpnTcpPoolTestConn) SetWriteDeadline(time.Time) error {
	return nil
}

func (self *ovpnTcpPoolTestConn) Close() error {
	self.closeOnce.Do(func() {
		close(self.closed)
	})
	return nil
}

func (self *ovpnTcpPoolTestConn) waitWrites(t *testing.T, count int) {
	t.Helper()
	for i := range count {
		select {
		case <-self.written:
		case <-time.After(10 * time.Second):
			t.Fatalf("%d of %d frames were written", i, count)
		}
	}
}

// The writer closes the conn after it has ended the transport and drained
// the queue.
func (self *ovpnTcpPoolTestConn) waitClosed(t *testing.T) {
	t.Helper()
	select {
	case <-self.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the writer did not stop")
	}
}

// Waits until the pools hold no more taken roots than baseline: every frame
// the transport took is back in its pool.
func ovpnTcpPoolTestSettle(t *testing.T, baseline uint64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for baseline < connect.MessagePoolOutstandingCount() {
		if !time.Now().Before(deadline) {
			t.Fatalf("%d pooled frames were not returned", connect.MessagePoolOutstandingCount()-baseline)
		}
		time.Sleep(time.Millisecond)
	}
}

func ovpnTcpPoolTestPacket(n int, label byte) []byte {
	return bytes.Repeat([]byte{label}, n)
}

// The packets of a tcp stream, each after its 16 bit length.
func ovpnTcpPoolTestPackets(t *testing.T, stream []byte) [][]byte {
	t.Helper()
	var packets [][]byte
	for len(stream) != 0 {
		if len(stream) < 2 {
			t.Fatal("a partial length on the stream")
		}
		n := int(binary.BigEndian.Uint16(stream))
		if len(stream) < 2+n {
			t.Fatal("a partial packet on the stream")
		}
		packets = append(packets, stream[2:2+n])
		stream = stream[2+n:]
	}
	return packets
}

// Each frame the writer writes is a pooled root still taken, the stream
// carries every packet with its length in order, the caller's packets are
// unchanged, and once the transport ends every frame is back in its pool.
func TestOvpnTcpTransportWritesPooledFramesAndReturnsThem(t *testing.T) {
	baseline := connect.MessagePoolOutstandingCount()
	conn := newOvpnTcpPoolTestConn()
	transport := newOvpnTcpTransport(context.Background(), &goroutineGroup{}, conn, netip.MustParseAddrPort("192.0.2.1:1194"), 64)

	var packets [][]byte
	for i := range 40 {
		packet := ovpnTcpPoolTestPacket(1+i*97%ovpnMaxPacketSize, byte(i))
		packets = append(packets, packet)
		if err := transport.send(packet); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(packet, ovpnTcpPoolTestPacket(len(packet), byte(i))) {
			t.Fatal("send changed the caller's packet")
		}
	}
	conn.waitWrites(t, len(packets))
	transport.close()
	conn.waitClosed(t)
	ovpnTcpPoolTestSettle(t, baseline)

	conn.stateLock.Lock()
	defer conn.stateLock.Unlock()
	if conn.taken != len(packets) || conn.other != 0 {
		t.Fatalf("%d frames were written from a taken pooled root and %d not", conn.taken, conn.other)
	}
	got := ovpnTcpPoolTestPackets(t, conn.output.Bytes())
	if len(got) != len(packets) {
		t.Fatalf("%d packets on the stream, want %d", len(got), len(packets))
	}
	for i := range packets {
		if !bytes.Equal(got[i], packets[i]) {
			t.Fatalf("packet %d changed on the stream", i)
		}
	}
}

// Frames still queued when the transport ends are returned, not written, by
// the writer's drain. A send to a full queue, or to an ended transport,
// returns its frame at once.
func TestOvpnTcpTransportReturnsFramesThatAreNotWritten(t *testing.T) {
	baseline := connect.MessagePoolOutstandingCount()
	conn := newOvpnTcpPoolTestConn()
	conn.gate = make(chan struct{})
	const queueSize = 8
	transport := newOvpnTcpTransport(context.Background(), &goroutineGroup{}, conn, netip.MustParseAddrPort("192.0.2.2:1194"), queueSize)

	// the writer holds a frame in its write; the queue fills behind it
	queued := 0
	full := false
	for i := range 4 * queueSize {
		err := transport.send(ovpnTcpPoolTestPacket(1500, byte(i)))
		if err == nil {
			queued++
		} else {
			full = true
		}
	}
	if !full || queued < queueSize {
		t.Fatalf("%d frames queued and full=%t, want a full queue of %d", queued, full, queueSize)
	}

	transport.close()
	// the held write finishes; the writer then stops and drains
	close(conn.gate)
	conn.waitClosed(t)
	if err := transport.send(ovpnTcpPoolTestPacket(300, 0x7f)); err != errOvpnSessionClosed {
		t.Fatalf("a send after the end: %v", err)
	}
	if 0 < len(transport.queue) {
		t.Fatalf("%d frames were left in the queue", len(transport.queue))
	}
	ovpnTcpPoolTestSettle(t, baseline)
}

// Sends racing the end: a send whose frame goes in after the writer's drain
// drains the queue itself. However the sends and the end interleave, no
// frame is left in the queue or taken.
func TestOvpnTcpTransportSendsRacingTheEndLeaveNoFrame(t *testing.T) {
	baseline := connect.MessagePoolOutstandingCount()
	for range 50 {
		conn := newOvpnTcpPoolTestConn()
		conn.discard = true
		transport := newOvpnTcpTransport(context.Background(), &goroutineGroup{}, conn, netip.MustParseAddrPort("192.0.2.7:1194"), 4096)
		start := make(chan struct{})
		var senders sync.WaitGroup
		for i := range 4 {
			senders.Add(1)
			go func() {
				defer senders.Done()
				<-start
				for j := range 200 {
					err := transport.send(ovpnTcpPoolTestPacket(64+j, byte(i)))
					if err != nil && err != errOvpnSessionClosed {
						t.Error(err)
						return
					}
				}
			}()
		}
		close(start)
		transport.close()
		senders.Wait()
		conn.waitClosed(t)
		if 0 < len(transport.queue) {
			t.Fatalf("%d frames were left in the queue", len(transport.queue))
		}
	}
	ovpnTcpPoolTestSettle(t, baseline)
}

// The writer, when its context ends, ends the transport and returns what it
// had queued; later sends are refused.
func TestOvpnTcpTransportReturnsQueuedFramesWhenItsContextEnds(t *testing.T) {
	baseline := connect.MessagePoolOutstandingCount()
	conn := newOvpnTcpPoolTestConn()
	conn.gate = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	transport := newOvpnTcpTransport(ctx, &goroutineGroup{}, conn, netip.MustParseAddrPort("192.0.2.3:1194"), 16)
	for i := range 8 {
		if err := transport.send(ovpnTcpPoolTestPacket(200, byte(i))); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	close(conn.gate)
	conn.waitClosed(t)
	if err := transport.send(ovpnTcpPoolTestPacket(200, 0x10)); err != errOvpnSessionClosed {
		t.Fatalf("a send after the writer stopped: %v", err)
	}
	if 0 < len(transport.queue) {
		t.Fatalf("%d frames were left in the queue", len(transport.queue))
	}
	ovpnTcpPoolTestSettle(t, baseline)
}

// A frame is used only until its return: while another owner takes the same
// classes' roots, overwrites them and returns them as fast as it can, every
// packet reaches the stream unchanged. A use of a frame after its return would
// show here as a changed packet, and under -race as a race with the other
// owner's writes.
func TestOvpnTcpTransportFrameIsNotUsedAfterItsReturn(t *testing.T) {
	baseline := connect.MessagePoolOutstandingCount()
	conn := newOvpnTcpPoolTestConn()
	transport := newOvpnTcpTransport(context.Background(), &goroutineGroup{}, conn, netip.MustParseAddrPort("192.0.2.4:1194"), 4096)

	done := make(chan struct{})
	var scribble sync.WaitGroup
	scribble.Add(1)
	go func() {
		defer scribble.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			// the classes of the frames below: 2 and 4 KiB
			for _, n := range []int{1500, 3000} {
				root := connect.MessagePoolGet(n)
				for i := range root {
					root[i] = 0xee
				}
				connect.MessagePoolReturn(root)
			}
		}
	}()

	var packets [][]byte
	for i := range 2000 {
		packet := ovpnTcpPoolTestPacket(100+i*13%3000, byte(i))
		packets = append(packets, packet)
		if err := transport.send(packet); err != nil {
			t.Fatal(err)
		}
	}
	conn.waitWrites(t, len(packets))
	close(done)
	scribble.Wait()
	transport.close()
	conn.waitClosed(t)
	ovpnTcpPoolTestSettle(t, baseline)

	conn.stateLock.Lock()
	defer conn.stateLock.Unlock()
	got := ovpnTcpPoolTestPackets(t, conn.output.Bytes())
	if len(got) != len(packets) {
		t.Fatalf("%d packets on the stream, want %d", len(got), len(packets))
	}
	for i := range packets {
		if !bytes.Equal(got[i], packets[i]) {
			t.Fatalf("packet %d changed on the stream", i)
		}
	}
}

// A packet sent and written allocates nothing: its frame is a pooled root.
// Before, each send allocated its frame.
func TestOvpnTcpTransportSendAllocatesNothing(t *testing.T) {
	conn := newOvpnTcpPoolTestConn()
	conn.discard = true
	transport := newOvpnTcpTransport(context.Background(), &goroutineGroup{}, conn, netip.MustParseAddrPort("192.0.2.5:1194"), 64)
	defer func() {
		transport.close()
		conn.waitClosed(t)
	}()
	packet := ovpnTcpPoolTestPacket(1400, 0x42)
	sendOne := func() {
		if err := transport.send(packet); err != nil {
			t.Fatal(err)
		}
		<-conn.written
	}
	// one free root of the frame's class on every pool shard
	var roots [][]byte
	for range 8 {
		roots = append(roots, connect.MessagePoolGet(2+len(packet)))
	}
	for _, root := range roots {
		connect.MessagePoolReturn(root)
	}
	// counts the process's allocations, a goroutine left by another test's
	// included; over 1000 runs those add less than one a run
	if allocs := testing.AllocsPerRun(1000, sendOne); 1 <= allocs {
		t.Fatalf("a send and its write allocate %v times", allocs)
	}
}

// One packet sent and written.
func BenchmarkOvpnTcpTransportSend(b *testing.B) {
	conn := newOvpnTcpPoolTestConn()
	conn.discard = true
	transport := newOvpnTcpTransport(context.Background(), &goroutineGroup{}, conn, netip.MustParseAddrPort("192.0.2.6:1194"), 64)
	defer transport.close()
	packet := ovpnTcpPoolTestPacket(1400, 0x43)
	b.ReportAllocs()
	for b.Loop() {
		if err := transport.send(packet); err != nil {
			b.Fatal(err)
		}
		<-conn.written
	}
}

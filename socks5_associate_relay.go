package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// The listener's shared datagram relay: one udp socket at the listener's own
// address and port, which carries the datagrams of every association accepted
// on that listener.
//
// A relay socket of its own at an ephemeral port, as each association used to
// bind, cannot be reached through a port-forwarding front. warp's per-port
// dnat on the proxy hosts forwards exactly the service's own ports, tcp and
// udp alike, to the block's internal address, and the router in front opens
// only those. The listener's port is one of them, so a relay there is reached
// at the same public address and port as the listener (socksServer
// reachedAddrPort names them in the reply).
//
// Datagrams are matched to associations by source. A source pinned by an
// earlier datagram goes to its association. A new source goes to the oldest
// association still waiting for its first datagram whose control connection
// came from the source's address, preferring one whose request named the
// source's port. RFC 1928 §7 has the relay drop datagrams from any other
// address. A named port the source does not match is not refused, since a
// client behind nat names its local port, not the one its datagrams arrive
// from.
//
// The relay's reader never waits on an association: each association has a
// bounded queue, which its own forwarder drains, and a datagram that finds the
// queue full is dropped and counted. Safe for concurrent use.
type socksAssociationRelay struct {
	conn     *net.UDPConn
	settings *SocksProxySettings
	stats    *SocksStats

	stateLock sync.Mutex
	// the associations whose first datagram pinned a source
	sourceAssociations map[netip.AddrPort]*socksRelayAssociation
	// the associations waiting for their first datagram, by the address of
	// their control connection's peer, oldest first
	waitingAddrAssociations map[netip.Addr][]*socksRelayAssociation
}

// Binds the relay at the listener's address and port, the port the front
// forwards for udp too. nil when the listener is not bound to one ip and
// port, where a reply could leave from another address than the client
// reached and per-association sockets serve instead.
func listenSocksAssociationRelay(listener net.Listener, settings *SocksProxySettings, stats *SocksStats) (*socksAssociationRelay, error) {
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || len(tcpAddr.IP) == 0 || tcpAddr.IP.IsUnspecified() || tcpAddr.Port == 0 {
		return nil, nil
	}
	network := "udp6"
	if tcpAddr.IP.To4() != nil {
		network = "udp4"
	}
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: tcpAddr.IP, Port: tcpAddr.Port, Zone: tcpAddr.Zone})
	if err != nil {
		return nil, err
	}
	return &socksAssociationRelay{
		conn:                    conn,
		settings:                settings,
		stats:                   stats,
		sourceAssociations:      map[netip.AddrPort]*socksRelayAssociation{},
		waitingAddrAssociations: map[netip.Addr][]*socksRelayAssociation{},
	}, nil
}

// Reads and routes datagrams until ctx ends, then closes the socket. The
// caller joins it.
func (self *socksAssociationRelay) run(ctx context.Context) {
	stop := afterFuncAndJoin(ctx, func() {
		self.conn.Close()
	})
	defer func() {
		stop()
		self.conn.Close()
	}()

	pool := udpBufPool(self.settings.MaxDatagramSize)
	for {
		bufferPointer := pool.Get().(*[]byte)
		buffer := *bufferPointer
		n, source, err := self.conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			pool.Put(bufferPointer)
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			self.stats.AssociateRelayReadErrors.Add(1)
			select {
			case <-ctx.Done():
				return
			case <-time.After(self.settings.AssociateRelayReadRetryTimeout):
			}
			continue
		}
		if n == len(buffer) {
			// the read filled the sentinel byte: oversize, or truncated from
			// something larger (see socks5_associate.go)
			pool.Put(bufferPointer)
			self.stats.AssociateOversizeDatagrams.Add(1)
			continue
		}
		datagram := socksRelayDatagram{
			bufferPointer: bufferPointer,
			byteCount:     n,
			source:        netip.AddrPortFrom(source.Addr().Unmap(), source.Port()),
		}
		if !self.deliver(datagram) {
			pool.Put(bufferPointer)
		}
	}
}

// Hands a datagram to the association its source belongs to, without waiting.
// False when no association takes the source or its queue is full; the caller
// then keeps the buffer.
func (self *socksAssociationRelay) deliver(datagram socksRelayDatagram) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	association := self.routeWithLock(datagram.source)
	if association == nil {
		self.stats.AssociateForeignDatagrams.Add(1)
		return false
	}
	select {
	case association.datagrams <- datagram:
		return true
	default:
		self.stats.AssociateQueueDrops.Add(1)
		return false
	}
}

// The association a source belongs to: the one it is pinned to, or else the
// oldest waiting association of its address, which it then pins. A waiting
// association whose request named the source's port goes first.
func (self *socksAssociationRelay) routeWithLock(source netip.AddrPort) *socksRelayAssociation {
	if association, ok := self.sourceAssociations[source]; ok {
		return association
	}
	var match *socksRelayAssociation
	for _, association := range self.waitingAddrAssociations[source.Addr()] {
		if association.expectPort == source.Port() {
			match = association
			break
		}
		if match == nil {
			match = association
		}
	}
	if match == nil {
		return nil
	}
	self.removeWaitingWithLock(match)
	match.pinned = true
	match.source = source
	self.sourceAssociations[source] = match
	return match
}

func (self *socksAssociationRelay) removeWaitingWithLock(association *socksRelayAssociation) {
	waitingAssociations := slices.DeleteFunc(self.waitingAddrAssociations[association.expectAddr], func(waiting *socksRelayAssociation) bool {
		return waiting == association
	})
	if len(waitingAssociations) == 0 {
		delete(self.waitingAddrAssociations, association.expectAddr)
	} else {
		self.waitingAddrAssociations[association.expectAddr] = waitingAssociations
	}
}

// Registers an association that waits for its first datagram from
// expectAddr, the address of its control connection's peer. expectPort, the
// port its request named, only orders the match (0 names none).
func (self *socksAssociationRelay) open(expectAddr netip.Addr, expectPort uint16) *socksRelayAssociation {
	queueSize := max(1, self.settings.AssociateQueueSize)
	association := &socksRelayAssociation{
		relay:      self,
		expectAddr: expectAddr.Unmap(),
		expectPort: expectPort,
		datagrams:  make(chan socksRelayDatagram, queueSize),
		done:       make(chan struct{}),
	}
	if association.expectAddr.IsValid() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.waitingAddrAssociations[association.expectAddr] = append(self.waitingAddrAssociations[association.expectAddr], association)
	}
	return association
}

// One datagram the relay read for an association, in a buffer from the pool
// of the relay's datagram limit. Whoever takes it from the queue returns the
// buffer.
type socksRelayDatagram struct {
	bufferPointer *[]byte
	byteCount     int
	source        netip.AddrPort
}

// An association's view of the shared relay: its own datagrams in, and its
// replies out through the shared socket, so the replies leave from the address
// and port the client sends to. Reads and writes may run concurrently; Close
// releases a read in progress.
type socksRelayAssociation struct {
	relay      *socksAssociationRelay
	expectAddr netip.Addr
	expectPort uint16
	datagrams  chan socksRelayDatagram
	done       chan struct{}
	closeOnce  sync.Once

	// under the relay's stateLock
	pinned bool
	source netip.AddrPort
}

// Copies the next datagram of the association into b. A datagram larger than
// b fills it, which the caller treats as oversize.
func (self *socksRelayAssociation) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	select {
	case <-self.done:
		return 0, nil, net.ErrClosed
	default:
	}
	select {
	case datagram := <-self.datagrams:
		n := copy(b, (*datagram.bufferPointer)[:datagram.byteCount])
		udpBufPool(self.relay.settings.MaxDatagramSize).Put(datagram.bufferPointer)
		return n, net.UDPAddrFromAddrPort(datagram.source), nil
	case <-self.done:
		return 0, nil, net.ErrClosed
	}
}

func (self *socksRelayAssociation) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	select {
	case <-self.done:
		return 0, net.ErrClosed
	default:
	}
	return self.relay.conn.WriteToUDP(b, addr)
}

// Leaves the relay, so no datagram routes to the association any more, and
// returns the buffers its queue still holds. The shared socket stays open.
func (self *socksRelayAssociation) Close() error {
	self.closeOnce.Do(func() {
		func() {
			self.relay.stateLock.Lock()
			defer self.relay.stateLock.Unlock()
			if self.pinned {
				if self.relay.sourceAssociations[self.source] == self {
					delete(self.relay.sourceAssociations, self.source)
				}
			} else if self.expectAddr.IsValid() {
				self.relay.removeWaitingWithLock(self)
			}
		}()
		close(self.done)
		pool := udpBufPool(self.relay.settings.MaxDatagramSize)
		for {
			select {
			case datagram := <-self.datagrams:
				pool.Put(datagram.bufferPointer)
			default:
				return
			}
		}
	})
	return nil
}

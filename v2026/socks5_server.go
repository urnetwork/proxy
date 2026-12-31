package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/urnetwork/connect/v2026"
)

// socksDialFunc dials an egress connection for a request. network is "tcp" or "udp".
// The same callback serves CONNECT and every UDP ASSOCIATE flow, so all egress
// goes through one path (e.g. a tunnel dialer).
type socksDialFunc func(ctx context.Context, req *Request, network, addr string) (net.Conn, error)

// socksServer is a SOCKS5 server. Build it with newSocksServer.
type socksServer struct {
	settings *SocksProxySettings

	// Dial performs egress. Required.
	Dial socksDialFunc

	// ValidUser authenticates username/password. If nil, "no authentication"
	// is offered instead; if non-nil, username/password auth is required.
	ValidUser func(user, pass, userAddr string) bool

	// ReportDialOutcome, when set, receives how each CONNECT's and each UDP
	// flow's dial ended (SocksProxy.ReportDialOutcome). Nil reports nothing.
	ReportDialOutcome func(req *Request, network string, outcome DialOutcome)

	// Log receives PANICS, and a listener's setup failures, only. Nothing on the
	// user-driven data path logs — a client would be able to drive it at line
	// rate. See socks5_stats.go.
	Log connect.Logger

	stats SocksStats
	drain drainState

	// replaces socksOriginalDestination, so a test can stand in for a nat in
	// front of the listener
	originalDestinationForTest func(net.Conn) (netip.AddrPort, bool)
}

func newSocksServer(settings *SocksProxySettings) *socksServer {
	return &socksServer{settings: settings}
}

func (s *socksServer) logger() connect.Logger {
	if s.Log != nil {
		return s.Log
	}
	return connect.DefaultLogger()
}

// ListenAndServe listens on network/addr and serves connections until ctx is
// canceled or Accept fails. Each connection is served on its own goroutine with
// panic isolation; canceling ctx also tears down in-flight associations.
func (s *socksServer) ListenAndServe(ctx context.Context, network, addr string) error {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, network, addr)
	if err != nil {
		return err
	}
	return s.serve(ctx, l)
}

// Serves an already-created listener; admission and graceful draining match ListenAndServe.
func (self *socksServer) serve(ctx context.Context, l net.Listener) error {
	// a drain that already began closes the listener; do not serve it
	if !self.drain.registerListener(l) {
		return nil
	}
	defer self.drain.unregisterListener(l)

	runCtx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	workers.Add(1)
	go func() {
		defer workers.Done()
		<-runCtx.Done()
		l.Close()
	}()

	// the udp relay of every association accepted here, at the listener's own
	// address and port. It lives as long as the serving scope, past a drain's
	// listener close, since drained associations keep relaying.
	sharedRelay, err := listenSocksAssociationRelay(l, self.settings, &self.stats)
	if err != nil {
		// associations bind their own ephemeral ports, which a port-forwarding
		// front does not reach
		self.logger().Errorf("[socks]the udp relay could not bind the listener's port (%v); udp associate binds per-association ports\n", err)
	} else if sharedRelay != nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			connect.HandleError(func() { sharedRelay.run(runCtx) }, func() { self.stats.ServeFailures.Add(1) })
		}()
	}

	for {
		conn, err := l.Accept()
		if err != nil {
			// shutdown closes the listener out from under Accept; a clean exit
			if runCtx.Err() != nil {
				return nil
			}
			if self.drain.Draining() {
				// drain closed the listener. In-flight connections keep
				// relaying under runCtx, so do NOT return yet — returning
				// would run the deferred cancel and kill them. Block until
				// the caller ends the drain by canceling ctx, which remains
				// the hard teardown.
				select {
				case <-runCtx.Done():
				}
				return nil
			}
			return err
		}
		// Account the accepted connection before handing it to a goroutine.
		// Drain and admission share one lock, so WaitIdle cannot observe zero
		// in the scheduling gap and return just before this session starts.
		if !self.drain.tryEnter() {
			conn.Close()
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			// A connection that fails to serve is a normal, client-driven outcome
			// (a bad handshake, an unreachable destination, a client that hung up).
			// Logging it would let a client drive unbounded log I/O, so it is not
			// logged; ServeConn records what it needs in SocksStats.
			self.serveConn(runCtx, conn, sharedRelay)
		}()
	}
}

// ServeConn serves a single SOCKS5 connection to completion and closes it. It
// has no listener, so an association binds its own relay port.
func (s *socksServer) ServeConn(ctx context.Context, conn net.Conn) (err error) {
	if !s.drain.tryEnter() {
		conn.Close()
		return errors.New("socks5: proxy is draining")
	}
	return s.serveConn(ctx, conn, nil)
}

// serveConn serves a connection whose drain admission has already been
// counted. ListenAndServe admits synchronously before goroutine handoff;
// direct ServeConn callers are admitted by the wrapper above. sharedRelay is
// the accepting listener's udp relay, nil for none.
func (s *socksServer) serveConn(ctx context.Context, conn net.Conn, sharedRelay *socksAssociationRelay) (err error) {
	// One session per connection, so connection-scoped active tracking covers
	// CONNECT relays and UDP associations (both block in here for their whole
	// life).
	defer s.drain.exit()
	joinClose := afterFuncAndJoin(ctx, func() { conn.Close() })
	defer func() {
		joinClose()
		conn.Close()
	}()
	defer func() {
		if r := recover(); r != nil {
			s.stats.ServeFailures.Add(1)
			s.logger().Errorf("[socks]panic serving a connection: %v", r)
			err = fmt.Errorf("socks5: panic: %v", r)
		}
	}()

	if hs := s.settings.HandshakeTimeout; 0 < hs {
		conn.SetDeadline(time.Now().Add(hs))
	}

	br := bufio.NewReader(conn)

	authCtx, err := s.negotiate(conn, br)
	if err != nil {
		return err
	}

	req, err := readRequest(br)
	if err != nil {
		if errors.Is(err, errUnrecognizedAddrType) {
			writeReply(conn, repAddrTypeNotSupported, nil)
		}
		return err
	}
	req.AuthContext = authCtx
	req.LocalAddr = conn.LocalAddr()
	req.RemoteAddr = conn.RemoteAddr()

	switch req.Command {
	case cmdConnect:
		return s.handleConnect(ctx, conn, br, req)
	case cmdAssociate:
		return s.handleAssociate(ctx, conn, req, sharedRelay)
	default:
		writeReply(conn, repCommandNotSupported, nil)
		return fmt.Errorf("socks5: unsupported command %#x", req.Command)
	}
}

// negotiate performs method selection and authentication.
func (s *socksServer) negotiate(conn net.Conn, br *bufio.Reader) (*AuthContext, error) {
	methods, err := readMethods(br)
	if err != nil {
		return nil, err
	}

	userAddr := ""
	if conn.RemoteAddr() != nil {
		userAddr = conn.RemoteAddr().String()
	}

	if s.ValidUser != nil {
		if !containsByte(methods, methodUserPass) {
			conn.Write([]byte{socksVersion, methodNoAcceptable})
			return nil, errNoAcceptableAuth
		}
		if _, err := conn.Write([]byte{socksVersion, methodUserPass}); err != nil {
			return nil, err
		}
		user, pass, err := readUserPass(br)
		if err != nil {
			return nil, err
		}
		if !s.ValidUser(user, pass, userAddr) {
			conn.Write([]byte{userPassVersion, authFailure})
			return nil, errAuthFailed
		}
		if _, err := conn.Write([]byte{userPassVersion, authSuccess}); err != nil {
			return nil, err
		}
		return &AuthContext{
			Method:  methodUserPass,
			Payload: map[string]string{"username": user, "password": pass},
		}, nil
	}

	if !containsByte(methods, methodNoAuth) {
		conn.Write([]byte{socksVersion, methodNoAcceptable})
		return nil, errNoAcceptableAuth
	}
	if _, err := conn.Write([]byte{socksVersion, methodNoAuth}); err != nil {
		return nil, err
	}
	return &AuthContext{Method: methodNoAuth, Payload: map[string]string{}}, nil
}

// handleConnect handles a CONNECT request: dial the target, reply, then relay.
//
// The client is watched while the dial runs, as an http CONNECT's is
// (watchClientClose): a client that hangs up cancels the dial's context, so an
// abandoned dial ends then rather than at the end of its own budget. The watch
// reads the client, so whatever the client sends ahead of the reply is kept and
// relayed first, after the bytes the request's reader had already buffered.
func (s *socksServer) handleConnect(ctx context.Context, conn net.Conn, br *bufio.Reader, req *Request) error {
	buffered := drainBuffered(br)
	dialCtx, dialCancel := context.WithCancel(ctx)
	defer dialCancel()
	// the handshake's read deadline bounds negotiation; while the dial runs,
	// its expiry would read as the client leaving
	conn.SetReadDeadline(time.Time{})
	watch := watchClientClose(dialCtx, dialCancel, conn)
	target, err := s.Dial(dialCtx, req, "tcp", req.DestAddr.String())
	early := watch.stop()
	if err != nil {
		s.stats.ConnectDialErrors.Add(1)
		outcome := DialOutcome{End: DialEndFailed, Err: err}
		switch {
		case dialCtx.Err() != nil:
			// the client left, or the proxy is shutting down
			s.stats.ConnectClientsGone.Add(1)
			outcome.End = DialEndClientGone
		case errors.Is(err, context.DeadlineExceeded):
			outcome.End = DialEndTimeout
		}
		s.reportDialOutcome(req, "tcp", outcome)
		writeReply(conn, socksReplyCodeForDialError(err), nil)
		return fmt.Errorf("socks5: connect %s: %w", req.DestAddr, err)
	}
	s.reportDialOutcome(req, "tcp", DialOutcome{End: DialEndDialed})
	defer target.Close()

	// The data phase manages its own deadlines.
	conn.SetDeadline(time.Time{})

	if err := writeReply(conn, repSuccess, target.LocalAddr()); err != nil {
		return err
	}

	relayCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	return socksRelayConns(
		relayCtx,
		cancel,
		relayEndpoint{Reader: newClientConnReader(conn, buffered, early), Writer: conn},
		relayEndpoint{Reader: target, Writer: target},
		s.settings.ProxyReadTimeout,
		s.settings.ProxyWriteTimeout,
	)
}

// Reports how one dial ended, when the server has a ReportDialOutcome.
func (s *socksServer) reportDialOutcome(req *Request, network string, outcome DialOutcome) {
	if s.ReportDialOutcome != nil {
		s.ReportDialOutcome(req, network, outcome)
	}
}

// socksReplyCodeForDialError maps a dial error to a SOCKS5 reply code, handling both
// syscall errno wrapping and the string forms surfaced by gVisor/gonet.
func socksReplyCodeForDialError(err error) uint8 {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return repConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return repNetworkUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH):
		return repHostUnreachable
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "refused"):
		return repConnectionRefused
	case strings.Contains(msg, "network is unreachable"):
		return repNetworkUnreachable
	default:
		return repHostUnreachable
	}
}

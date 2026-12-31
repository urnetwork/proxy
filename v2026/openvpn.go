package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/urnetwork/connect/v2026"
)

// The OpenVPN bridge: a minimal OpenVPN server for the one profile URnetwork
// hands out, beside the WireGuard bridge (wg.go). Stock OpenVPN clients connect
// to it, and each client's tunnel goes into its proxy's hosted device through
// the same WgTun as a WireGuard peer's, so its traffic leaves through the
// network's providers and gets the device's source NAT.
//
// It accepts exactly the issued profile and refuses everything else (owner,
// 2026-12-10: "a minimal version of openvpn that only support the exact
// configuration of profile we hand out"):
//   - tls-crypt-v2 on every control packet, with a key of each profile's own,
//     whose metadata names the profile. A packet without a valid key, or of an
//     unknown or revoked profile, gets no answer, before any TLS work.
//   - TLS 1.3 only, from crypto/tls, with the profile's ECDSA P-256 client
//     certificate, whose SHA-256 the profile names.
//   - Key method 2 with the data keys from the TLS keying material exporter
//     (tls-ekm), so OpenVPN 2.6 or later.
//   - P_DATA_V2 with a peer id and AES-256-GCM, no compression.
//   - tun mode with an IPv4 tunnel, as the WireGuard profile.
//
// A client that differs after TLS is told why with AUTH_FAILED, so it stops
// rather than retries. The server never renegotiates; it follows the client's
// soft resets (hourly by default) and ends a session whose key gets older than
// KeyLifetime.
//
// The tunnel ends here, inside the operator, so it has no sealed session, as
// for the WireGuard bridge.

// The id of a profile, which its tls-crypt-v2 metadata and its client
// certificate's common name both carry.
type OpenVpnProfileId [16]byte

// The profile id as its certificate's common name: a lower case uuid.
func (self OpenVpnProfileId) String() string {
	b := self[:]
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// The version of the metadata OpenVpnProfileMetadata writes.
const ovpnProfileMetadataVersion = 1

// The tls-crypt-v2 metadata of a profile's key: openvpn's user type, a version
// byte and the profile id.
func OpenVpnProfileMetadata(profileId OpenVpnProfileId) []byte {
	metadata := make([]byte, 0, 2+len(profileId))
	metadata = append(metadata, OpenVpnTlsCryptV2MetadataTypeUser, ovpnProfileMetadataVersion)
	return append(metadata, profileId[:]...)
}

func parseOpenVpnProfileMetadata(metadata []byte) (profileId OpenVpnProfileId, ok bool) {
	if len(metadata) != 2+len(profileId) || metadata[0] != OpenVpnTlsCryptV2MetadataTypeUser || metadata[1] != ovpnProfileMetadataVersion {
		return profileId, false
	}
	copy(profileId[:], metadata[2:])
	return profileId, true
}

// One profile the bridge accepts.
type OpenVpnClient struct {
	ProfileId OpenVpnProfileId
	// the transport selected when the profile was issued (udp or tcp)
	Transport string
	// the SHA-256 of the profile's client certificate (DER)
	CertificateSha256 [32]byte
	// the proxy whose device the profile's tunnel uses. The profiles of one
	// proxy hold one tunnel at a time: a new session replaces the last.
	ProxyKey string
	// for a replaced profile, when it stops; zero for none
	ExpireTime time.Time
	// opens the proxy's hosted device, as WgClient.Tun does
	Tun func() (WgTun, error)
}

func (self *OpenVpnClient) live(now time.Time) bool {
	return self.ExpireTime.IsZero() || now.Before(self.ExpireTime)
}

func DefaultOpenVpnProxySettings() *OpenVpnProxySettings {
	return &OpenVpnProxySettings{
		// X25519MLKEM768 first, and X25519 from a client without it: the
		// owner's choice (2026-12-10). Stats().KeyExchanges counts each
		// handshake by group (the server's urnetwork_proxy_openvpn_key_exchanges).
		CurvePreferences:            []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		HandshakeTimeout:            60 * time.Second,
		ControlRetransmitTimeout:    1 * time.Second,
		ControlRetransmitMaxTimeout: 8 * time.Second,
		PingInterval:                10 * time.Second,
		PingRestart:                 60 * time.Second,
		ReceiveTimeout:              120 * time.Second,
		// clients renegotiate hourly; a key twice that old means the client
		// stopped, and a new session gets new keys
		KeyLifetime:          2 * time.Hour,
		KeyTransitionTimeout: 60 * time.Second,
		EndLinger:            3 * time.Second,
		MaintenanceInterval:  250 * time.Millisecond,
		// connect.DefaultTunnelMtu: the packets the hosted device carries
		TunMtu:                     1280,
		Dns:                        []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		MaxSessions:                100_000,
		NewSessionsPerSecond:       500,
		NewSessionsBurst:           1000,
		SourceNewSessionsPerMinute: 30,
		SourceNewSessionsBurst:     10,
		ReceiveSequenceSize:        256,
		PendingPacketCount:         64,
		TunRetryTimeout:            1 * time.Second,
		TcpWriteQueueSize:          512,
		CloseFlushTimeout:          1 * time.Second,
	}
}

type OpenVpnProxySettings struct {
	// Log, when set, receives the bridge's few lines. nil is
	// connect.DefaultLogger(). No line names a client or an address.
	Log connect.Logger

	// The tls-crypt-v2 server keys. Any unwraps a client key, so a rotated
	// key goes on working beside its successor.
	TlsCryptV2ServerKeys []*OpenVpnTlsCryptV2ServerKey
	// The server certificate (ECDSA P-256, the name the profile verifies)
	// and the CA that issues client certificates.
	Certificate tls.Certificate
	ClientCas   *x509.CertPool
	// The key exchange groups, in order.
	CurvePreferences []tls.CurveID
	// The one TLS 1.3 cipher suite accepted, or 0 for any of TLS 1.3's.
	// crypto/tls picks the suite and cannot be told which, so a profile that
	// pins one must make the client offer only it.
	Tls13CipherSuite uint16
	// marks the udp sockets for policy routing, as the WireGuard bridge does
	FirewallMark int

	HandshakeTimeout            time.Duration
	ControlRetransmitTimeout    time.Duration
	ControlRetransmitMaxTimeout time.Duration
	// pushed to the client: it pings after PingInterval of silence and
	// restarts after PingRestart without a packet
	PingInterval time.Duration
	PingRestart  time.Duration
	// a session without a packet from its client for this long closes
	ReceiveTimeout time.Duration
	// a session whose newest key is older than this ends with RESTART
	KeyLifetime time.Duration
	// how long a renegotiated-away key still decrypts
	KeyTransitionTimeout time.Duration
	// how long an ending session stays to have its last message acked
	EndLinger           time.Duration
	MaintenanceInterval time.Duration
	// pushed to clients that take a pushed mtu
	TunMtu int
	Dns    []netip.Addr

	MaxSessions                int
	NewSessionsPerSecond       float64
	NewSessionsBurst           int
	SourceNewSessionsPerMinute float64
	SourceNewSessionsBurst     int
	// return packets queued for one client
	ReceiveSequenceSize int
	// client packets held while the tunnel's device opens
	PendingPacketCount int
	// after a failed device open, packets wait this long for the next
	TunRetryTimeout time.Duration
	// tcp packets queued for one client; more are dropped, as udp drops them
	TcpWriteQueueSize int
	// how long Close waits for the sessions' last messages
	CloseFlushTimeout time.Duration

	// AuthorizeClient, when set, is asked before each key of a session is
	// used: its error is the client's AUTH_FAILED reason. URnetwork checks the
	// plan here.
	AuthorizeClient func(*OpenVpnClient) error
	// SessionEstablished, when set, is told of each session that opens a
	// tunnel.
	SessionEstablished func(*OpenVpnClient)
}

// Counts of the bridge, cumulative except Sessions.
type OpenVpnStats struct {
	Sessions       int
	Established    uint64
	Renegotiations uint64
	ControlResends uint64
	ClientExits    uint64
	Revoked        uint64
	Replaced       uint64
	Refusals       map[string]uint64
	// failures of this program that ended one session, or dropped one packet of
	// none, and nothing else
	Failures uint64
	// TLS handshakes by key exchange group (X25519MLKEM768, X25519) and by
	// TLS 1.3 suite: what the clients in use can do
	KeyExchanges      map[string]uint64
	CipherSuites      map[string]uint64
	PacketsToClient   uint64
	PacketsFromClient uint64
	PacketsToTunnel   uint64
}

// The bounded refusal labels.
var ovpnRefusalLabels = []string{
	"unknown_profile", "rate_limited", "max_sessions", "bad_packet", "replay",
	"tls", "tls_version", "tls_suite", "user_pass", "client_options",
	"authorize", "establish",
}

type OpenVpnProxy struct {
	ctx    context.Context
	cancel context.CancelFunc

	settings *OpenVpnProxySettings
	log      connect.Logger

	stateLock sync.RWMutex
	clients   map[OpenVpnProfileId]*OpenVpnClient
	// when each client was last added, for the full set's removals
	clientAddTimes map[OpenVpnProfileId]time.Time
	udpSessions    map[netip.AddrPort]*ovpnSession
	peerSessions   map[uint32]*ovpnSession
	sessions       map[*ovpnSession]struct{}
	// the established session of each proxy
	proxySessions map[string]*ovpnSession

	// serializes the attachments of tunnels to their devices: a device takes
	// one, and an old session's detach must not undo a new one's attach
	attachLock sync.Mutex
	attached   map[string]ovpnTunnelAttachment
	// each proxy's tunnel address (proxyTunnelAddrs), under attachLock
	tunnelAddrs map[string]ovpnTunnelAddrs

	limiter    *rate.Limiter
	sourceLock sync.Mutex
	// keyed by source address and by profile id
	sourceLimiters map[any]*ovpnSourceLimit
	// the client session ids of recent resets, against replays
	seenResets map[ovpnSessionId]time.Time

	listenerLock sync.Mutex
	closers      []io.Closer
	ready        chan struct{}
	readyOnce    sync.Once
	closeOnce    sync.Once

	established       atomic.Uint64
	renegotiations    atomic.Uint64
	controlResends    atomic.Uint64
	clientExits       atomic.Uint64
	revoked           atomic.Uint64
	replaced          atomic.Uint64
	failures          atomic.Uint64
	packetsToClient   atomic.Uint64
	packetsFromClient atomic.Uint64
	packetsToTunnel   atomic.Uint64
	refusals          map[string]*atomic.Uint64

	handshakeLock sync.Mutex
	keyExchanges  map[string]uint64
	cipherSuites  map[string]uint64

	// every goroutine the bridge starts, which CloseAndWait joins
	workers goroutineGroup
}

type ovpnSourceLimit struct {
	limiter  *rate.Limiter
	lastUsed time.Time
}

func NewOpenVpnProxyWithDefaults(ctx context.Context) *OpenVpnProxy {
	return NewOpenVpnProxy(ctx, DefaultOpenVpnProxySettings())
}

func NewOpenVpnProxy(ctx context.Context, settings *OpenVpnProxySettings) *OpenVpnProxy {
	cancelCtx, cancel := context.WithCancel(ctx)
	log := settings.Log
	if log == nil {
		log = connect.DefaultLogger()
	}
	refusals := map[string]*atomic.Uint64{}
	for _, label := range ovpnRefusalLabels {
		refusals[label] = &atomic.Uint64{}
	}
	p := &OpenVpnProxy{
		ctx:            cancelCtx,
		cancel:         cancel,
		ready:          make(chan struct{}),
		settings:       settings,
		log:            log,
		clients:        map[OpenVpnProfileId]*OpenVpnClient{},
		clientAddTimes: map[OpenVpnProfileId]time.Time{},
		udpSessions:    map[netip.AddrPort]*ovpnSession{},
		peerSessions:   map[uint32]*ovpnSession{},
		sessions:       map[*ovpnSession]struct{}{},
		proxySessions:  map[string]*ovpnSession{},
		attached:       map[string]ovpnTunnelAttachment{},
		tunnelAddrs:    map[string]ovpnTunnelAddrs{},
		limiter:        rate.NewLimiter(rate.Limit(settings.NewSessionsPerSecond), max(1, settings.NewSessionsBurst)),
		sourceLimiters: map[any]*ovpnSourceLimit{},
		seenResets:     map[ovpnSessionId]time.Time{},
		refusals:       refusals,
		keyExchanges:   map[string]uint64{},
		cipherSuites:   map[string]uint64{},
	}
	p.workers.Go(func() { connect.HandleError(p.runMaintenance, cancel) })
	return p
}

// Closes once both transports have bound their listeners.
func (self *OpenVpnProxy) Ready() <-chan struct{} {
	return self.ready
}

// The lifetime of the bridge, including failure to bind or loss of a listener.
func (self *OpenVpnProxy) Ctx() context.Context {
	return self.ctx
}

// Listens on the port for udp and tcp, on ipv4 and, when ipv6 is set, ipv6,
// and serves until the bridge closes.
func (self *OpenVpnProxy) ListenAndServe(ipv4 string, ipv6 string, port int) error {
	defer self.cancel()
	self.log.Infof("[ovpn]ipv4=%s ipv6=%s port=%d fwmark=%d\n", ipv4, ipv6, port, self.settings.FirewallMark)
	var udpConns []*net.UDPConn
	var tcpListeners []net.Listener
	closeAll := func() {
		for _, conn := range udpConns {
			conn.Close()
		}
		for _, listener := range tcpListeners {
			listener.Close()
		}
	}
	for _, family := range []struct{ network, ip string }{{"4", ipv4}, {"6", ipv6}} {
		if family.ip == "" {
			continue
		}
		addr := net.JoinHostPort(family.ip, strconv.Itoa(port))
		udpConn, err := ovpnListenUdp(self.ctx, "udp"+family.network, addr, self.settings.FirewallMark)
		if err != nil {
			closeAll()
			return err
		}
		udpConns = append(udpConns, udpConn)
		tcpListener, err := (&net.ListenConfig{}).Listen(self.ctx, "tcp"+family.network, addr)
		if err != nil {
			closeAll()
			return err
		}
		tcpListeners = append(tcpListeners, tcpListener)
	}
	return self.Serve(udpConns, tcpListeners)
}

// Serves the sockets until the bridge closes, and closes them.
func (self *OpenVpnProxy) Serve(udpConns []*net.UDPConn, tcpListeners []net.Listener) error {
	defer self.cancel()
	self.listenerLock.Lock()
	for _, conn := range udpConns {
		self.closers = append(self.closers, conn)
	}
	for _, listener := range tcpListeners {
		self.closers = append(self.closers, listener)
	}
	self.listenerLock.Unlock()

	var wg sync.WaitGroup
	for _, conn := range udpConns {
		wg.Add(1)
		self.workers.Go(func() {
			defer wg.Done()
			defer self.cancel()
			connect.HandleError(func() { self.serveUdp(conn) }, self.cancel)
		})
	}
	for _, listener := range tcpListeners {
		wg.Add(1)
		self.workers.Go(func() {
			defer wg.Done()
			defer self.cancel()
			connect.HandleError(func() { self.acceptTcp(listener) }, self.cancel)
		})
	}
	if len(udpConns) > 0 && len(tcpListeners) > 0 && self.ctx.Err() == nil {
		self.readyOnce.Do(func() { close(self.ready) })
	}
	<-self.ctx.Done()
	// A socket can end service before the host drains. Finish existing
	// sessions now, including UDP tunnels without a connection reader.
	_ = self.Close()
	// Close may already have run before Serve registered these sockets.
	self.closeListeners()
	wg.Wait()
	return nil
}

func (self *OpenVpnProxy) closeListeners() {
	self.listenerLock.Lock()
	defer self.listenerLock.Unlock()
	for _, closer := range self.closers {
		closer.Close()
	}
	self.closers = nil
}

// Tells every client to reconnect and closes the bridge: at a deploy the
// clients come back to the new instance at once, as a WireGuard handoff does.
// Its goroutines may still be ending when it returns; CloseAndWait joins them.
func (self *OpenVpnProxy) Close() error {
	self.closeOnce.Do(func() {
		sessions := self.sessionList()
		for _, session := range sessions {
			session.end("RESTART", "shutdown")
		}
		if 0 < len(sessions) {
			deadline := time.Now().Add(self.settings.CloseFlushTimeout)
			for time.Now().Before(deadline) && self.anyUnacked(sessions) {
				select {
				case <-self.ctx.Done():
					deadline = time.Now()
				case <-time.After(50 * time.Millisecond):
				}
			}
		}
		self.cancel()
		self.closeListeners()
		// Also the sessions made while the others flushed: an established
		// key reads its control channel until its session closes, whatever
		// the context. A session made from here on has a canceled context,
		// so its handshake fails and it closes itself.
		for _, session := range self.sessionList() {
			session.close("shutdown")
		}
	})
	return nil
}

// Closes the bridge as Close does, then waits for every goroutine the bridge
// started to end: its maintenance, Serve's socket loops and connections, and
// each session's key states, tunnel, device opens and close. A host whose
// logger or callbacks must not be called after its close joins the bridge
// this way. Never call it from the bridge's own callbacks (SessionEstablished,
// AuthorizeClient, a client's Tun factory): they run on goroutines it joins.
func (self *OpenVpnProxy) CloseAndWait() error {
	err := self.Close()
	self.workers.Wait()
	return err
}

func (self *OpenVpnProxy) anyUnacked(sessions []*ovpnSession) bool {
	for _, session := range sessions {
		session.lock.Lock()
		unacked := false
		for _, keyState := range session.keyStates {
			if 0 < len(keyState.reliable.out) {
				unacked = true
			}
		}
		session.lock.Unlock()
		if unacked {
			return true
		}
	}
	return false
}

// Adds or replaces clients. A client whose certificate changed loses its
// sessions.
func (self *OpenVpnProxy) AddClients(clients ...*OpenVpnClient) {
	now := time.Now()
	var ended []*ovpnSession
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, client := range clients {
			if previous := self.clients[client.ProfileId]; previous != nil {
				if previous.CertificateSha256 != client.CertificateSha256 || previous.Transport != client.Transport {
					ended = append(ended, self.sessionsOfWithLock(client.ProfileId)...)
				} else if !previous.ExpireTime.Equal(client.ExpireTime) {
					for _, session := range self.sessionsOfWithLock(client.ProfileId) {
						session.profileExpiry.Store(&client.ExpireTime)
					}
				}
			}
			self.clients[client.ProfileId] = client
			self.clientAddTimes[client.ProfileId] = now
		}
	}()
	for _, session := range ended {
		session.end("AUTH_FAILED,this profile was replaced", "replaced")
	}
}

// Revokes clients: their new sessions get no answer, and their sessions end.
func (self *OpenVpnProxy) RemoveClients(profileIds ...OpenVpnProfileId) {
	self.removeClients(nil, profileIds...)
}

// Applies the full set of clients read at syncStartTime: adds them, and
// removes the clients added before syncStartTime that the set does not hold.
func (self *OpenVpnProxy) SyncClients(clients []*OpenVpnClient, syncStartTime time.Time) {
	self.AddClients(clients...)
	keep := map[OpenVpnProfileId]bool{}
	for _, client := range clients {
		keep[client.ProfileId] = true
	}
	var stale []OpenVpnProfileId
	self.stateLock.RLock()
	for profileId := range self.clients {
		if !keep[profileId] {
			stale = append(stale, profileId)
		}
	}
	self.stateLock.RUnlock()
	self.removeClients(&syncStartTime, stale...)
}

func (self *OpenVpnProxy) removeClients(addedBefore *time.Time, profileIds ...OpenVpnProfileId) {
	var ended []*ovpnSession
	proxyKeys := map[string]bool{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, profileId := range profileIds {
			if addedBefore != nil && !self.clientAddTimes[profileId].Before(*addedBefore) {
				continue
			}
			client, ok := self.clients[profileId]
			if !ok {
				continue
			}
			proxyKeys[client.ProxyKey] = true
			delete(self.clients, profileId)
			delete(self.clientAddTimes, profileId)
			ended = append(ended, self.sessionsOfWithLock(profileId)...)
		}
	}()
	self.forgetTunnelAddrs(proxyKeys)
	for _, session := range ended {
		self.revoked.Add(1)
		session.end("AUTH_FAILED,this profile was revoked", "revoked")
	}
}

// Removes every client of the proxies, for proxies that no longer exist:
// their new sessions get no answer, and their sessions end with AUTH_FAILED,
// so a client stops instead of retrying. Returns the number of sessions
// ended.
func (self *OpenVpnProxy) RemoveProxies(proxyKeys ...string) int {
	removed := map[string]bool{}
	for _, proxyKey := range proxyKeys {
		removed[proxyKey] = true
	}
	var ended []*ovpnSession
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for profileId, client := range self.clients {
			if removed[client.ProxyKey] {
				delete(self.clients, profileId)
				delete(self.clientAddTimes, profileId)
			}
		}
		for session := range self.sessions {
			if removed[session.client.ProxyKey] {
				ended = append(ended, session)
			}
		}
	}()
	self.forgetTunnelAddrs(removed)
	for _, session := range ended {
		self.revoked.Add(1)
		session.end("AUTH_FAILED,this proxy was removed", "proxy removed")
	}
	return len(ended)
}

// The proxies with a session, established or in its handshake.
func (self *OpenVpnProxy) SessionProxyKeys() []string {
	self.stateLock.RLock()
	defer self.stateLock.RUnlock()
	proxyKeys := map[string]bool{}
	for session := range self.sessions {
		proxyKeys[session.client.ProxyKey] = true
	}
	return slices.Collect(maps.Keys(proxyKeys))
}

func (self *OpenVpnProxy) sessionsOfWithLock(profileId OpenVpnProfileId) []*ovpnSession {
	var sessions []*ovpnSession
	for session := range self.sessions {
		if session.profileId == profileId {
			sessions = append(sessions, session)
		}
	}
	return sessions
}

// Selects the live client for this listener while the profile map is locked.
func (self *OpenVpnProxy) clientWithLock(profileId OpenVpnProfileId, transport string, now time.Time) *OpenVpnClient {
	client := self.clients[profileId]
	if client == nil || client.Transport != transport || !client.live(now) {
		return nil
	}
	return client
}

func (self *OpenVpnProxy) ClientCount() int {
	self.stateLock.RLock()
	defer self.stateLock.RUnlock()
	return len(self.clients)
}

func (self *OpenVpnProxy) SessionCount() int {
	self.stateLock.RLock()
	defer self.stateLock.RUnlock()
	return len(self.sessions)
}

func (self *OpenVpnProxy) Stats() OpenVpnStats {
	stats := OpenVpnStats{
		Sessions:          self.SessionCount(),
		Established:       self.established.Load(),
		Renegotiations:    self.renegotiations.Load(),
		ControlResends:    self.controlResends.Load(),
		ClientExits:       self.clientExits.Load(),
		Revoked:           self.revoked.Load(),
		Replaced:          self.replaced.Load(),
		Failures:          self.failures.Load(),
		Refusals:          map[string]uint64{},
		PacketsToClient:   self.packetsToClient.Load(),
		PacketsFromClient: self.packetsFromClient.Load(),
		PacketsToTunnel:   self.packetsToTunnel.Load(),
	}
	for label, count := range self.refusals {
		stats.Refusals[label] = count.Load()
	}
	self.handshakeLock.Lock()
	stats.KeyExchanges = maps.Clone(self.keyExchanges)
	stats.CipherSuites = maps.Clone(self.cipherSuites)
	self.handshakeLock.Unlock()
	return stats
}

// Counts a handshake's group and suite. Both come from the bridge's own
// short lists, so the labels stay bounded.
func (self *OpenVpnProxy) countHandshake(state tls.ConnectionState) {
	self.handshakeLock.Lock()
	defer self.handshakeLock.Unlock()
	self.keyExchanges[state.CurveID.String()] += 1
	self.cipherSuites[tls.CipherSuiteName(state.CipherSuite)] += 1
}

func (self *OpenVpnProxy) countRefusal(label string) {
	if count, ok := self.refusals[label]; ok {
		count.Add(1)
	}
}

func (self *OpenVpnProxy) sessionList() []*ovpnSession {
	self.stateLock.RLock()
	defer self.stateLock.RUnlock()
	sessions := make([]*ovpnSession, 0, len(self.sessions))
	for session := range self.sessions {
		sessions = append(sessions, session)
	}
	return sessions
}

// Whether a new session may start now: one global budget, one per source
// address and one per profile, so neither a busy address nor a leaked profile
// takes the bridge's.
func (self *OpenVpnProxy) allowNewSession(source netip.Addr, profileId OpenVpnProfileId, now time.Time) bool {
	self.sourceLock.Lock()
	limit := func(key any) *ovpnSourceLimit {
		limit, ok := self.sourceLimiters[key]
		if !ok {
			limit = &ovpnSourceLimit{limiter: rate.NewLimiter(
				rate.Limit(self.settings.SourceNewSessionsPerMinute/60),
				max(1, self.settings.SourceNewSessionsBurst),
			)}
			self.sourceLimiters[key] = limit
		}
		limit.lastUsed = now
		return limit
	}
	sourceAllowed := limit(source).limiter.AllowN(now, 1)
	profileAllowed := limit(profileId).limiter.AllowN(now, 1)
	self.sourceLock.Unlock()
	return sourceAllowed && profileAllowed && self.limiter.AllowN(now, 1)
}

// Whether a session was made for the client session id in the last two
// handshake times.
func (self *OpenVpnProxy) resetSeen(sessionId ovpnSessionId, now time.Time) bool {
	self.sourceLock.Lock()
	defer self.sourceLock.Unlock()
	seen, ok := self.seenResets[sessionId]
	return ok && now.Sub(seen) < 2*self.settings.HandshakeTimeout
}

// Remembers the client session id of a session made, at most MaxSessions of
// them; past that the oldest are forgotten first.
func (self *OpenVpnProxy) noteReset(sessionId ovpnSessionId, now time.Time) {
	self.sourceLock.Lock()
	defer self.sourceLock.Unlock()
	if self.settings.MaxSessions <= len(self.seenResets) {
		self.forgetResetsWithLock(now, true)
	}
	self.seenResets[sessionId] = now
}

func (self *OpenVpnProxy) forgetResetsWithLock(now time.Time, full bool) {
	cutoff := now.Add(-2 * self.settings.HandshakeTimeout)
	for sessionId, seen := range self.seenResets {
		if seen.Before(cutoff) {
			delete(self.seenResets, sessionId)
		}
	}
	if full && self.settings.MaxSessions <= len(self.seenResets) {
		// all recent: forget half, any half
		n := len(self.seenResets) / 2
		for sessionId := range self.seenResets {
			if n == 0 {
				break
			}
			delete(self.seenResets, sessionId)
			n -= 1
		}
	}
}

func (self *OpenVpnProxy) runMaintenance() {
	lastSourceSweep := time.Now()
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-time.After(self.settings.MaintenanceInterval):
		}
		now := time.Now()
		for _, session := range self.sessionList() {
			// one session's fault ends that session, not the bridge
			connect.HandleError(func() { session.tick(now) }, session.fail)
		}
		if time.Minute <= now.Sub(lastSourceSweep) {
			lastSourceSweep = now
			self.sourceLock.Lock()
			for key, limit := range self.sourceLimiters {
				if 10*time.Minute < now.Sub(limit.lastUsed) {
					delete(self.sourceLimiters, key)
				}
			}
			self.forgetResetsWithLock(now, false)
			self.sourceLock.Unlock()
		}
	}
}

// The largest packet read; OpenVPN's own frames stay well under it.
const ovpnMaxPacketSize = 4096

func (self *OpenVpnProxy) serveUdp(conn *net.UDPConn) {
	buf := make([]byte, ovpnMaxPacketSize)
	for {
		n, addr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if self.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < 1 || len(buf) <= n {
			continue
		}
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		self.receiveUdpAlone(conn, buf[:n], addr, time.Now())
	}
}

// Handles one packet of the loop that reads every client's. A failure ends the
// packet's own session, which it may have left half done; a packet of no session
// is dropped, as every stranger's is until it proves itself.
func (self *OpenVpnProxy) receiveUdpAlone(conn *net.UDPConn, packet []byte, addr netip.AddrPort, now time.Time) {
	defer func() {
		if r := recover(); r != nil {
			// raised again only for HandleError's record of where it happened
			connect.HandleError(func() { panic(r) })
			if session := self.udpSession(packet, addr); session != nil {
				session.fail()
			} else {
				self.failures.Add(1)
			}
		}
	}()
	self.receiveUdp(conn, packet, addr, now)
}

// The session a udp packet belongs to, nil for none.
func (self *OpenVpnProxy) udpSession(packet []byte, addr netip.AddrPort) *ovpnSession {
	self.stateLock.RLock()
	defer self.stateLock.RUnlock()
	if ovpnOpcode(packet[0]) == ovpnOpDataV2 {
		if peerId, ok := ovpnDataV2PeerId(packet); ok {
			return self.peerSessions[peerId]
		}
		return nil
	}
	return self.udpSessions[addr]
}

func (self *OpenVpnProxy) receiveUdp(conn *net.UDPConn, packet []byte, addr netip.AddrPort, now time.Time) {
	op := ovpnOpcode(packet[0])
	if op == ovpnOpDataV2 {
		peerId, ok := ovpnDataV2PeerId(packet)
		if !ok {
			return
		}
		self.stateLock.RLock()
		session := self.peerSessions[peerId]
		self.stateLock.RUnlock()
		if session == nil || session.transport.isTcp() {
			return
		}
		if session.receiveData(packet, now) == nil {
			// a client whose address changed (a phone that moved networks)
			// floats once its packet authenticates
			if transport := session.transport.(*ovpnUdpTransport); transport.remote() != addr {
				self.float(session, transport, addr)
			}
		}
		return
	}

	self.stateLock.RLock()
	session := self.udpSessions[addr]
	self.stateLock.RUnlock()
	if op == ovpnOpHardResetClientV3 {
		if session != nil && len(packet) > ovpnSessionIdSize && [8]byte(packet[1:9]) == [8]byte(session.clientSessionId) {
			// a resend of the reset that made the session
			_ = session.receiveControl(packet, now)
			return
		}
		transport := &ovpnUdpTransport{conn: conn}
		transport.addr.Store(&addr)
		newSession, err := self.acceptReset(packet, transport, now)
		if err != nil {
			return
		}
		if session != nil {
			// the client started over from the same address
			session.close("reset")
		}
		self.stateLock.Lock()
		self.udpSessions[addr] = newSession
		self.stateLock.Unlock()
		newSession.start()
		return
	}
	if session != nil && session.receiveControl(packet, now) != nil {
		self.countRefusal("bad_packet")
	}
}

func (self *OpenVpnProxy) float(session *ovpnSession, transport *ovpnUdpTransport, addr netip.AddrPort) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.sessions[session]; !ok {
		return
	}
	old := transport.remote()
	if self.udpSessions[old] == session {
		delete(self.udpSessions, old)
	}
	if other := self.udpSessions[addr]; other != nil && other != session {
		// another session held the address; the authenticated client wins
		self.workers.Go(func() { connect.HandleError(func() { other.close("address taken") }) })
	}
	self.udpSessions[addr] = session
	transport.addr.Store(&addr)
}

func (self *OpenVpnProxy) acceptTcp(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if self.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		self.workers.Go(func() {
			connect.HandleError(func() { self.serveTcp(conn) }, func() { self.failures.Add(1) })
		})
	}
}

func (self *OpenVpnProxy) serveTcp(conn net.Conn) {
	defer conn.Close()
	remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return
	}
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	transport := newOvpnTcpTransport(self.ctx, &self.workers, conn, remote, self.settings.TcpWriteQueueSize)
	defer transport.close()

	// the first packet must come within the handshake time
	_ = conn.SetReadDeadline(time.Now().Add(self.settings.HandshakeTimeout))
	var session *ovpnSession
	defer func() {
		if session != nil {
			session.close("tcp closed")
		}
	}()
	header := make([]byte, 2)
	buf := make([]byte, ovpnMaxPacketSize)
	for {
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(header))
		if n < 1 || len(buf) < n {
			return
		}
		if _, err := io.ReadFull(conn, buf[:n]); err != nil {
			return
		}
		packet := buf[:n]
		now := time.Now()
		if session == nil {
			if ovpnOpcode(packet[0]) != ovpnOpHardResetClientV3 {
				return
			}
			session, err = self.acceptReset(packet, transport, now)
			if err != nil {
				return
			}
			session.start()
			// the receive timeout governs from here
			_ = conn.SetReadDeadline(time.Time{})
			continue
		}
		if session.isClosed() {
			return
		}
		switch ovpnOpcode(packet[0]) {
		case ovpnOpDataV2:
			if peerId, ok := ovpnDataV2PeerId(packet); ok && peerId == session.peerId {
				_ = session.receiveData(packet, now)
			}
		default:
			if session.receiveControl(packet, now) != nil {
				self.countRefusal("bad_packet")
			}
		}
	}
}

// A Tun factory's error when the client's proxy is gone for good: the
// session ends with AUTH_FAILED instead of waiting on a device that cannot
// open.
var ErrOpenVpnClientGone = errors.New("openvpn client's proxy is gone")

var (
	errOvpnUnknownProfile = errors.New("openvpn profile unknown")
	errOvpnRateLimited    = errors.New("openvpn new session rate limited")
	errOvpnMaxSessions    = errors.New("openvpn sessions at their limit")
	errOvpnBadReset       = errors.New("openvpn reset invalid")
)

// Makes a session from a client's hard reset. Nothing is answered unless the
// reset carries a valid tls-crypt-v2 key of a profile the bridge holds.
func (self *OpenVpnProxy) acceptReset(packet []byte, transport ovpnTransport, now time.Time) (*ovpnSession, error) {
	if ovpnKeyId(packet[0]) != 0 {
		self.countRefusal("bad_packet")
		return nil, errOvpnBadReset
	}
	// The budgets below count only resets that authenticate: junk from
	// spoofed sources, which costs a WKc check of a few microseconds, must
	// not spend the new sessions real clients need.
	wrapped, wkc, err := splitOvpnWkc(packet)
	if err != nil {
		self.countRefusal("bad_packet")
		return nil, err
	}
	var kc, metadata []byte
	err = errOvpnTlsCryptV2WkcAuth
	for _, serverKey := range self.settings.TlsCryptV2ServerKeys {
		if kc, metadata, err = serverKey.UnwrapClientKey(wkc); err == nil {
			break
		}
	}
	if err != nil {
		self.countRefusal("bad_packet")
		return nil, err
	}
	defer clear(kc)
	profileId, ok := parseOpenVpnProfileMetadata(metadata)
	if !ok {
		self.countRefusal("unknown_profile")
		return nil, errOvpnUnknownProfile
	}
	profileTransport := OpenVpnTransportUdp
	if transport.isTcp() {
		profileTransport = OpenVpnTransportTcp
	}
	self.stateLock.RLock()
	client := self.clientWithLock(profileId, profileTransport, now)
	self.stateLock.RUnlock()
	if client == nil {
		self.countRefusal("unknown_profile")
		return nil, errOvpnUnknownProfile
	}
	tlsCrypt, err := newOvpnTlsCryptKeys(kc, true)
	if err != nil {
		return nil, err
	}
	h, cleartext, err := tlsCrypt.unwrap(wrapped)
	if err != nil {
		self.countRefusal("bad_packet")
		return nil, err
	}
	m, err := parseOvpnControlMessage(cleartext, true)
	if err != nil || m.messageId != 0 || 0 < len(m.acks) {
		self.countRefusal("bad_packet")
		return nil, errOvpnBadReset
	}
	// A client starts each session with a new random session id, so a reset
	// whose session id was seen is a replay, from wherever it comes; a resend
	// from the client's own address reached its session before this.
	if self.resetSeen(h.sessionId, now) {
		self.countRefusal("replay")
		return nil, errOvpnReplay
	}
	if !self.allowNewSession(transport.remote().Addr(), profileId, now) {
		// not noted as seen: the client's resends may try again
		self.countRefusal("rate_limited")
		return nil, errOvpnRateLimited
	}
	self.noteReset(h.sessionId, now)
	serverSessionId, err := newOvpnSessionId()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(self.ctx)
	session := &ovpnSession{
		proxy:           self,
		transport:       transport,
		client:          client,
		profileId:       profileId,
		clientSessionId: h.sessionId,
		serverSessionId: serverSessionId,
		tlsCrypt:        tlsCrypt,
		created:         now,
		ctx:             ctx,
		cancel:          cancel,
		keyStates:       map[byte]*ovpnKeyState{},
		controlSendTime: uint32(now.Unix()),
	}
	session.controlReplay.accept(uint64(h.netTime)<<32 | uint64(h.packetId))
	session.lastReceiveNanos.Store(now.UnixNano())
	session.lastSendNanos.Store(now.UnixNano())
	keyState := session.newKeyState(0, now)
	keyState.reliable.queue(ovpnOpHardResetServerV2, nil)
	keyState.reliable.receive(m)

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// A refresh can finish while the initial packet is being verified. Adopt
	// its current deadline, or decline the session if the profile changed.
	current := self.clientWithLock(profileId, profileTransport, time.Now())
	if current == nil || current.CertificateSha256 != client.CertificateSha256 {
		cancel()
		self.countRefusal("unknown_profile")
		return nil, errOvpnUnknownProfile
	}
	session.client = current
	session.profileExpiry.Store(&current.ExpireTime)
	if self.settings.MaxSessions <= len(self.sessions) {
		cancel()
		self.countRefusal("max_sessions")
		return nil, errOvpnMaxSessions
	}
	// a random peer id: it is on every data packet, so a counter would tell
	// how many sessions the bridge made
	for {
		session.peerId = mathrand.Uint32N(ovpnMaxPeerId + 1)
		if _, taken := self.peerSessions[session.peerId]; !taken {
			break
		}
	}
	self.peerSessions[session.peerId] = session
	self.sessions[session] = struct{}{}
	return session, nil
}

// Starts a new session's first key and sends the server's reset.
func (self *ovpnSession) start() {
	self.lock.Lock()
	// deferred: a failure here is contained by a caller that closes the session
	defer self.lock.Unlock()
	keyState := self.keyStates[0]
	self.proxy.workers.Go(func() {
		self.runKeyStateAlone(keyState)
	})
	self.flushWithLock(time.Now())
}

// Runs one key's negotiation, whose failure ends its session alone.
func (self *ovpnSession) runKeyStateAlone(keyState *ovpnKeyState) {
	connect.HandleError(func() { self.runKeyState(keyState) }, self.fail)
}

func (self *ovpnSession) isClosed() bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.closed
}

// Ends the previous owner and reports the new session after its tunnel and
// ownership have been published together.
func (self *OpenVpnProxy) sessionEstablished(session *ovpnSession, replaced *ovpnSession) {
	self.established.Add(1)
	if replaced != nil && replaced != session {
		self.replaced.Add(1)
		replaced.end("HALT,another connection of this proxy replaced this one", "replaced")
	}
	if self.settings.SessionEstablished != nil {
		connect.HandleError(func() { self.settings.SessionEstablished(session.client) })
	}
}

func (self *OpenVpnProxy) sessionClosed(session *ovpnSession, tunnel *ovpnTunnel, reason string) {
	// deferred: a tunnel whose release fails leaves nothing of the session behind
	defer self.forgetSession(session)
	if tunnel != nil {
		self.releaseTunnel(tunnel)
	}
}

func (self *OpenVpnProxy) forgetSession(session *ovpnSession) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.sessions, session)
	if self.peerSessions[session.peerId] == session {
		delete(self.peerSessions, session.peerId)
	}
	if udp, ok := session.transport.(*ovpnUdpTransport); ok {
		if addr := udp.remote(); self.udpSessions[addr] == session {
			delete(self.udpSessions, addr)
		}
	}
	if self.proxySessions[session.client.ProxyKey] == session {
		delete(self.proxySessions, session.client.ProxyKey)
	}
	if session.transport.isTcp() {
		session.transport.close()
	}
}

// The tls config of one session: TLS 1.3 only, a client certificate the CA
// issued for the profile the session's tls-crypt-v2 key named, and that
// certificate exactly.
func (self *OpenVpnProxy) tlsConfig(session *ovpnSession) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{self.settings.Certificate},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              self.settings.ClientCas,
		CurvePreferences:       self.settings.CurvePreferences,
		SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("no client certificate")
			}
			leaf := state.PeerCertificates[0]
			if leaf.Subject.CommonName != session.profileId.String() {
				return errors.New("client certificate is of another profile")
			}
			if !ovpnCertificateMatches(leaf.Raw, session.client.CertificateSha256) {
				return errors.New("client certificate is not the profile's")
			}
			return nil
		},
	}
}

// The tunnel of an established session: its address inside the tunnel, and
// its attachment to the proxy's hosted device.
type ovpnTunnel struct {
	proxy      *OpenVpnProxy
	session    *ovpnSession
	client     *OpenVpnClient
	addr       netip.Addr
	gateway    netip.Addr
	prefixBits int
	receive    chan []byte
	done       chan struct{}

	lock       sync.Mutex
	tun        WgTun
	opening    bool
	retryAfter time.Time
	pending    [][]byte
	closed     bool
}

// Draws a proxy's tunnel address: a random /30 in 10/8, away from the subnets
// home and office networks use most. It does not reach a provider: the
// device's NAT rewrites the source before any packet leaves the host.
//
// 10.0.0.0/24 must stay out of the draw (ovpnCommonSubnet). The privacy NAT
// (connect tunnel_nat.go, landing before this bridge) sends every connection
// from its reserved list, 10.0.0.2 to 10.0.0.9, and refuses to map a tun or
// peer address of that list; a hosted device asked to map one cancels itself
// (server proxy_device_tunnel_nat.go mapPeerTunnelNatAddressWithLock).
func newOvpnTunnelAddrs() (addr netip.Addr, gateway netip.Addr) {
	for {
		var b [4]byte
		_, _ = rand.Read(b[1:])
		b[0] = 10
		b[3] &^= 0x03
		if ovpnCommonSubnet(b) {
			continue
		}
		gateway = netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3] + 1})
		addr = netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3] + 2})
		return
	}
}

// The /24s of 10/8 that home routers, virtual machines and OpenVPN itself use
// by default. 10.0.0.0/24 also holds the privacy NAT's reserved list.
func ovpnCommonSubnet(b [4]byte) bool {
	switch [2]byte{b[1], b[2]} {
	case [2]byte{0, 0}, [2]byte{0, 1}, [2]byte{0, 2}, [2]byte{1, 1}, [2]byte{1, 10},
		[2]byte{6, 0}, [2]byte{8, 0}, [2]byte{10, 10}, [2]byte{74, 0}, [2]byte{90, 90},
		[2]byte{211, 55}, [2]byte{37, 129}, [2]byte{252, 0}, [2]byte{100, 0}, [2]byte{0, 10}:
		return true
	}
	return false
}

// A proxy's tunnel address and gateway, drawn at its first session and kept
// while the bridge holds a client of the proxy. Every session of the proxy
// gets the same address, so its device holds one peer address however often
// the client reconnects: the privacy NAT maps each address a device attaches
// and keeps the mapping until the device closes.
type ovpnTunnelAddrs struct {
	addr    netip.Addr
	gateway netip.Addr
}

func (self *OpenVpnProxy) proxyTunnelAddrs(proxyKey string) ovpnTunnelAddrs {
	self.attachLock.Lock()
	defer self.attachLock.Unlock()
	addrs, ok := self.tunnelAddrs[proxyKey]
	if !ok {
		addrs.addr, addrs.gateway = newOvpnTunnelAddrs()
		self.tunnelAddrs[proxyKey] = addrs
	}
	return addrs
}

// Forgets the tunnel addresses of proxies the bridge holds no client of. A
// session still ending keeps the address in its tunnel.
func (self *OpenVpnProxy) forgetTunnelAddrs(proxyKeys map[string]bool) {
	if len(proxyKeys) == 0 {
		return
	}
	self.stateLock.RLock()
	for _, client := range self.clients {
		delete(proxyKeys, client.ProxyKey)
	}
	self.stateLock.RUnlock()
	self.attachLock.Lock()
	defer self.attachLock.Unlock()
	for proxyKey := range proxyKeys {
		delete(self.tunnelAddrs, proxyKey)
	}
}

func (self *OpenVpnProxy) openTunnel(session *ovpnSession) (*ovpnTunnel, error) {
	addrs := self.proxyTunnelAddrs(session.client.ProxyKey)
	addr, gateway := addrs.addr, addrs.gateway
	tunnel := &ovpnTunnel{
		proxy:      self,
		session:    session,
		client:     session.client,
		addr:       addr,
		gateway:    gateway,
		prefixBits: 30,
		receive:    make(chan []byte, self.settings.ReceiveSequenceSize),
		done:       make(chan struct{}),
	}
	self.workers.Go(func() { connect.HandleError(tunnel.run, session.fail) })
	return tunnel, nil
}

// Returns the attached device, or queues the borrowed packet while it opens.
// A nil packet warms the device. Publication and queueing share one lock so
// a packet cannot arrive after the opener has taken its pending batch.
func (self *ovpnTunnel) currentTun(now time.Time, packet []byte) WgTun {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed {
		return nil
	}
	if self.tun != nil && self.tun.Active() {
		return self.tun
	}
	if packet != nil && len(self.pending) < self.proxy.settings.PendingPacketCount {
		self.pending = append(self.pending, connect.MessagePoolCopy(packet))
	}
	if !self.opening && !now.Before(self.retryAfter) {
		self.opening = true
		self.proxy.workers.Go(func() { connect.HandleError(self.openDevice, self.session.fail) })
	}
	return nil
}

// One cold open. The device is published only after its receive address is
// installed, and only if this session still owns the tunnel.
func (self *ovpnTunnel) openDevice() {
	tun, err := self.client.Tun()
	if err != nil || tun == nil {
		self.lock.Lock()
		self.opening = false
		self.retryAfter = time.Now().Add(self.proxy.settings.TunRetryTimeout)
		self.lock.Unlock()
		if errors.Is(err, ErrOpenVpnClientGone) {
			self.session.end("AUTH_FAILED,this proxy was removed", "client gone")
		}
		return
	}
	tun.UpdateActivity()
	for _, packet := range self.proxy.attach(self, tun) {
		if tun.Send(packet) {
			self.proxy.packetsToTunnel.Add(1)
		}
		connect.MessagePoolReturn(packet)
	}
}

// A packet from the client. Only IPv4 from the session's own address goes
// in; the hosted device rewrites that address before the packet leaves.
func (self *ovpnTunnel) fromClient(packet []byte) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return
	}
	if source := netip.AddrFrom4([4]byte(packet[12:16])); source != self.addr {
		return
	}
	if tun := self.currentTun(time.Now(), packet); tun != nil && tun.Send(packet) {
		self.proxy.packetsToTunnel.Add(1)
	}
}

// Encrypts the device's return packets to the client.
func (self *ovpnTunnel) run() {
	scratch := make([]byte, 0, ovpnMaxPacketSize)
	for {
		select {
		case <-self.done:
			return
		case packet := <-self.receive:
			if _, err := self.session.sendData(packet, scratch); err == nil {
				self.proxy.packetsToClient.Add(1)
			}
			connect.MessagePoolReturn(packet)
		}
	}
}

// The exact device and tunnel whose receive address is installed.
type ovpnTunnelAttachment struct {
	tunnel *ovpnTunnel
	tun    WgTun
}

// Serializes device attachment with release. A slow open may outlive its
// session. Only the current session of this proxy can publish the result.
func (self *OpenVpnProxy) attach(tunnel *ovpnTunnel, tun WgTun) [][]byte {
	self.attachLock.Lock()
	defer self.attachLock.Unlock()
	key := tunnel.client.ProxyKey
	self.stateLock.RLock()
	current := self.proxySessions[key]
	self.stateLock.RUnlock()
	tunnel.lock.Lock()
	closed := tunnel.closed
	tunnel.lock.Unlock()
	if closed || current != tunnel.session {
		return nil
	}
	if previous := self.attached[key]; previous.tun != nil && previous.tun != tun {
		setWgTunReceive(previous.tun, previous.tunnel.addr, nil)
	}
	setWgTunReceive(tun, tunnel.addr, tunnel.receive)
	self.attached[key] = ovpnTunnelAttachment{tunnel: tunnel, tun: tun}

	tunnel.lock.Lock()
	defer tunnel.lock.Unlock()
	tunnel.opening = false
	tunnel.tun = tun
	pending := tunnel.pending
	tunnel.pending = nil
	return pending
}

// Closes the tunnel in the same ordering as attachments and removes its
// receive address if it still owns the device.
func (self *OpenVpnProxy) releaseTunnel(tunnel *ovpnTunnel) {
	self.attachLock.Lock()
	defer self.attachLock.Unlock()
	tunnel.lock.Lock()
	if tunnel.closed {
		tunnel.lock.Unlock()
		return
	}
	tunnel.closed = true
	pending := tunnel.pending
	tunnel.pending = nil
	tunnel.lock.Unlock()

	key := tunnel.client.ProxyKey
	if previous := self.attached[key]; previous.tunnel == tunnel {
		delete(self.attached, key)
		setWgTunReceive(previous.tun, tunnel.addr, nil)
	}
	for _, packet := range pending {
		connect.MessagePoolReturn(packet)
	}
	close(tunnel.done)
	for {
		select {
		case packet := <-tunnel.receive:
			connect.MessagePoolReturn(packet)
		default:
			return
		}
	}
}

// A udp client: the bridge's socket and the client's address, which floats.
type ovpnUdpTransport struct {
	conn *net.UDPConn
	addr atomic.Pointer[netip.AddrPort]
}

func (self *ovpnUdpTransport) send(packet []byte) error {
	_, err := self.conn.WriteToUDPAddrPort(packet, *self.addr.Load())
	return err
}

func (self *ovpnUdpTransport) remote() netip.AddrPort {
	return *self.addr.Load()
}

func (self *ovpnUdpTransport) isTcp() bool {
	return false
}

func (self *ovpnUdpTransport) close() {}

// A tcp client: packets with a 16 bit length, written by one goroutine from a
// bounded queue, so a slow client never blocks the session. A full queue
// drops, as a full udp path does; the control channel resends.
//
// Each frame is a pooled message buffer (connect message_pool.go) that send
// takes and hands to the queue. Whoever receives a frame from the queue owns
// it and returns it to the pool: the writer once it has written the frame, or
// a drain once the transport has ended. The writer ends the transport as it
// stops, for any reason, and then drains the queue. A send that queued its
// frame and then finds the transport ended drains too, because the writer's
// drain may have run before the frame went in. Each frame is received from
// the queue once, so it is returned once, and none is left in the queue.
type ovpnTcpTransport struct {
	conn      net.Conn
	addr      netip.AddrPort
	queue     chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

func newOvpnTcpTransport(ctx context.Context, workers *goroutineGroup, conn net.Conn, addr netip.AddrPort, queueSize int) *ovpnTcpTransport {
	t := &ovpnTcpTransport{
		conn:  conn,
		addr:  addr,
		queue: make(chan []byte, queueSize),
		done:  make(chan struct{}),
	}
	workers.Go(func() {
		connect.HandleError(func() {
			defer conn.Close()
			// the transport ends before the drain, so a send after the drain
			// returns its own frame
			defer t.drain()
			defer t.close()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.done:
					return
				case frame := <-t.queue:
					_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
					_, err := conn.Write(frame)
					connect.MessagePoolReturn(frame)
					if err != nil {
						return
					}
				}
			}
		})
	})
	return t
}

// The caller keeps packet; the frame is a pooled copy the queue owns.
func (self *ovpnTcpTransport) send(packet []byte) error {
	select {
	case <-self.done:
		return errOvpnSessionClosed
	default:
	}
	frame := connect.MessagePoolGet(2 + len(packet))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(packet)))
	copy(frame[2:], packet)
	select {
	case self.queue <- frame:
	default:
		connect.MessagePoolReturn(frame)
		return errors.New("openvpn tcp queue full")
	}
	// the transport may have ended, and its writer drained the queue, before
	// the frame went in
	select {
	case <-self.done:
		self.drain()
	default:
	}
	return nil
}

// Returns the frames in the queue to the pool. Called once the transport has
// ended: a frame received here is not written.
func (self *ovpnTcpTransport) drain() {
	for {
		select {
		case frame := <-self.queue:
			connect.MessagePoolReturn(frame)
		default:
			return
		}
	}
}

func (self *ovpnTcpTransport) remote() netip.AddrPort {
	return self.addr
}

func (self *ovpnTcpTransport) isTcp() bool {
	return true
}

func (self *ovpnTcpTransport) close() {
	self.closeOnce.Do(func() {
		close(self.done)
	})
}

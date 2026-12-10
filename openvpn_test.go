package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// The OpenVPN bridge's tests. The end-to-end ones run a real openvpn client
// (OPENVPN_BINARY, or openvpn on the PATH, or Homebrew's) and are skipped
// without one; the ones with a real tun device and real traffic run openvpn
// 2.6 in a linux container (openvpn_docker_test.go).

// A CA, a server certificate and a tls-crypt-v2 server key, made for one test.
type ovpnTestPki struct {
	caCertPem     []byte
	caKeyPem      []byte
	serverCertPem []byte
	serverKeyPem  []byte
	serverKey     *OpenVpnTlsCryptV2ServerKey
	issuer        *OpenVpnIssuer
}

func newOvpnTestPki(t testing.TB, profileTls OpenVpnProfileTls) *ovpnTestPki {
	t.Helper()
	now := time.Now()
	caCertPem, caKeyPem, err := GenerateOpenVpnCa("URnetwork OpenVPN test CA", now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	serverCertPem, serverKeyPem, err := IssueOpenVpnServerCertificate(caCertPem, caKeyPem, now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := GenerateOpenVpnTlsCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewOpenVpnIssuer(caCertPem, caKeyPem, serverKey.Pem(), profileTls)
	if err != nil {
		t.Fatal(err)
	}
	return &ovpnTestPki{
		caCertPem:     caCertPem,
		caKeyPem:      caKeyPem,
		serverCertPem: serverCertPem,
		serverKeyPem:  serverKeyPem,
		serverKey:     serverKey,
		issuer:        issuer,
	}
}

// A stand-in for the hosted device. It records what the bridge attaches,
// which is what the device's source NAT rewrites from, and every packet sent
// to it, and answers ICMP echo requests as a provider's host would.
type ovpnTestTun struct {
	lock        sync.Mutex
	receiveAddr netip.Addr
	receive     chan []byte
	attaches    []netip.Addr
	sent        [][]byte
	sentNotify  chan struct{}
	inactive    atomic.Bool
	opens       *atomic.Int64
}

func newOvpnTestTun() *ovpnTestTun {
	return &ovpnTestTun{sentNotify: make(chan struct{}, 1024), opens: &atomic.Int64{}}
}

func (self *ovpnTestTun) Active() bool         { return !self.inactive.Load() }
func (self *ovpnTestTun) UpdateActivity() bool { return !self.inactive.Load() }
func (self *ovpnTestTun) Cancel()              { self.inactive.Store(true) }

func (self *ovpnTestTun) SetReceive(receive chan []byte) {
	self.SetReceiveForAddress(netip.Addr{}, receive)
}

func (self *ovpnTestTun) SetReceiveForAddress(addr netip.Addr, receive chan []byte) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if receive == nil {
		addr = netip.Addr{}
	}
	self.receiveAddr = addr
	self.receive = receive
	if receive != nil {
		self.attaches = append(self.attaches, addr)
	}
}

func (self *ovpnTestTun) attached() (netip.Addr, bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.receiveAddr, self.receive != nil
}

func (self *ovpnTestTun) Send(packet []byte) bool {
	packetCopy := bytes.Clone(packet)
	self.lock.Lock()
	self.sent = append(self.sent, packetCopy)
	receive := self.receive
	receiveAddr := self.receiveAddr
	self.lock.Unlock()
	select {
	case self.sentNotify <- struct{}{}:
	default:
	}
	if reply := ovpnTestEchoReply(packetCopy); reply != nil && receive != nil {
		// the device's return path only reaches the attached address
		if netip.AddrFrom4([4]byte(reply[16:20])) == receiveAddr {
			select {
			case receive <- connect.MessagePoolCopy(reply):
			default:
			}
		}
	}
	return true
}

func (self *ovpnTestTun) sentPackets() [][]byte {
	self.lock.Lock()
	defer self.lock.Unlock()
	return append([][]byte(nil), self.sent...)
}

// The echo reply to an ICMP echo request, or nil.
func ovpnTestEchoReply(packet []byte) []byte {
	if len(packet) < 28 || packet[0] != 0x45 || packet[9] != 1 || packet[20] != 8 {
		return nil
	}
	reply := bytes.Clone(packet)
	copy(reply[12:16], packet[16:20])
	copy(reply[16:20], packet[12:16])
	reply[20] = 0
	reply[22], reply[23] = 0, 0
	binary.BigEndian.PutUint16(reply[22:24], ovpnTestChecksum(reply[20:]))
	reply[10], reply[11] = 0, 0
	binary.BigEndian.PutUint16(reply[10:12], ovpnTestChecksum(reply[:20]))
	return reply
}

func ovpnTestChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for 0xffff < sum {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// A bridge serving on loopback udp and tcp for one test.
type ovpnTestBridge struct {
	proxy   *OpenVpnProxy
	udpPort int
	tcpPort int
	host    string
}

func newOvpnTestBridge(t testing.TB, pki *ovpnTestPki, host string, configure func(*OpenVpnProxySettings)) *ovpnTestBridge {
	t.Helper()
	certificate, clientCas, serverKeys, _, err := OpenVpnServerTrust(pki.caCertPem, pki.serverCertPem, pki.serverKeyPem, pki.serverKey.Pem())
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultOpenVpnProxySettings()
	settings.Certificate = certificate
	settings.ClientCas = clientCas
	settings.TlsCryptV2ServerKeys = serverKeys
	settings.Log = ovpnTestLogger{t}
	if configure != nil {
		configure(settings)
	}
	ctx, cancel := context.WithCancel(context.Background())
	proxy := NewOpenVpnProxy(ctx, settings)
	listenIp := host
	if host == "localhost" {
		listenIp = "127.0.0.1"
	}
	udpConn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(listenIp), 0)))
	if err != nil {
		t.Fatal(err)
	}
	tcpListener, err := net.Listen("tcp4", net.JoinHostPort(listenIp, "0"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = proxy.Serve([]*net.UDPConn{udpConn}, []net.Listener{tcpListener})
	}()
	t.Cleanup(func() {
		_ = proxy.Close()
		cancel()
		<-done
	})
	return &ovpnTestBridge{
		proxy:   proxy,
		udpPort: udpConn.LocalAddr().(*net.UDPAddr).Port,
		tcpPort: tcpListener.Addr().(*net.TCPAddr).Port,
		host:    host,
	}
}

func (self *ovpnTestBridge) port(transport string) int {
	if transport == OpenVpnTransportTcp {
		return self.tcpPort
	}
	return self.udpPort
}

// Issues a profile and adds it to the bridge with a device of its own.
func (self *ovpnTestBridge) addProfile(t testing.TB, pki *ovpnTestPki, transport string, proxyKey string, tun *ovpnTestTun) *OpenVpnIssuedProfile {
	t.Helper()
	var profileId OpenVpnProfileId
	copy(profileId[:], connect.NewId().Bytes())
	profile, err := pki.issuer.IssueProfile(profileId, self.host, self.port(transport), transport, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	self.proxy.AddClients(&OpenVpnClient{
		ProfileId:         profileId,
		CertificateSha256: profile.CertificateSha256,
		ProxyKey:          proxyKey,
		Tun: func() (WgTun, error) {
			tun.opens.Add(1)
			return tun, nil
		},
	})
	return profile
}

// The openvpn client binary, or a skip.
func ovpnClientBinary(t testing.TB) string {
	t.Helper()
	if path := os.Getenv("OPENVPN_BINARY"); path != "" {
		return path
	}
	if path, err := exec.LookPath("openvpn"); err == nil {
		return path
	}
	for _, path := range []string{"/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn", "/usr/sbin/openvpn"} {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	t.Skip("no openvpn client binary; set OPENVPN_BINARY")
	return ""
}

// A running openvpn client and its log.
type ovpnTestClient struct {
	cmd     *exec.Cmd
	logLock sync.Mutex
	log     bytes.Buffer
	exited  chan struct{}
}

func (self *ovpnTestClient) Write(b []byte) (int, error) {
	self.logLock.Lock()
	defer self.logLock.Unlock()
	return self.log.Write(b)
}

func (self *ovpnTestClient) output() string {
	self.logLock.Lock()
	defer self.logLock.Unlock()
	return self.log.String()
}

// Waits for the log to show the text.
func (self *ovpnTestClient) waitFor(t testing.TB, text string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(self.output(), text) {
			return
		}
		select {
		case <-self.exited:
			if strings.Contains(self.output(), text) {
				return
			}
			t.Fatalf("openvpn exited before %q:\n%s", text, self.output())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("openvpn did not show %q in %s:\n%s", text, timeout, self.output())
}

func (self *ovpnTestClient) waitExit(timeout time.Duration) bool {
	select {
	case <-self.exited:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (self *ovpnTestClient) stop() {
	if self.cmd.Process != nil {
		_ = self.cmd.Process.Signal(os.Interrupt)
	}
	if !self.waitExit(5 * time.Second) {
		_ = self.cmd.Process.Kill()
		<-self.exited
	}
}

// Runs the openvpn client on the profile file, with no tun device and no
// change to the host's routes or dns: the profile's settings, the handshake,
// the push and the data channel's keepalives are all real.
func runOvpnTestClient(t testing.TB, binary string, ovpn string, extraArgs ...string) *ovpnTestClient {
	t.Helper()
	dir := t.TempDir()
	config := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(config, []byte(ovpn), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--config", config,
		"--dev", "null",
		"--ifconfig-noexec",
		"--route-noexec",
		"--pull-filter", "ignore", "dns ",
		"--pull-filter", "ignore", "dhcp-option",
		"--pull-filter", "ignore", "block-outside-dns",
		"--connect-retry-max", "1",
		"--verb", ovpnTestVerb(),
	}
	args = append(args, extraArgs...)
	client := &ovpnTestClient{exited: make(chan struct{})}
	client.cmd = exec.Command(binary, args...)
	client.cmd.Stdout = client
	client.cmd.Stderr = client
	client.cmd.Dir = dir
	if err := client.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = client.cmd.Wait()
		close(client.exited)
	}()
	t.Cleanup(client.stop)
	return client
}

func waitOvpnCondition(t testing.TB, timeout time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestOpenVpnClientConnects(t *testing.T) {
	binary := ovpnClientBinary(t)
	for _, transport := range []string{OpenVpnTransportUdp, OpenVpnTransportTcp} {
		t.Run(transport, func(t *testing.T) {
			pki := newOvpnTestPki(t, OpenVpnProfileTls{})
			bridge := newOvpnTestBridge(t, pki, "127.0.0.1", func(settings *OpenVpnProxySettings) {
				settings.PingInterval = 1 * time.Second
				settings.PingRestart = 4 * time.Second
			})
			tun := newOvpnTestTun()
			profile := bridge.addProfile(t, pki, transport, "proxy-a", tun)
			client := runOvpnTestClient(t, binary, profile.Ovpn)
			client.waitFor(t, "Initialization Sequence Completed", 30*time.Second)

			stats := bridge.proxy.Stats()
			if stats.Established != 1 || stats.Sessions != 1 {
				t.Fatalf("stats = %+v", stats)
			}
			// the tunnel attached to the device, at the address the client
			// was given: what the device's source NAT rewrites from
			waitOvpnCondition(t, 5*time.Second, "the tunnel's attach", func() bool {
				_, ok := tun.attached()
				return ok
			})
			addr, _ := tun.attached()
			if !strings.Contains(client.output(), "ifconfig "+addr.String()+" 255.255.255.252") {
				t.Fatalf("the client was not given the attached address %s:\n%s", addr, client.output())
			}
			// keepalives both ways for longer than the pushed ping-restart:
			// the client would restart if the server's did not decrypt
			time.Sleep(6 * time.Second)
			if strings.Contains(client.output(), "Inactivity timeout") || strings.Contains(client.output(), "SIGUSR1") {
				t.Fatalf("the client restarted:\n%s", client.output())
			}
			if bridge.proxy.Stats().PacketsFromClient < 3 {
				t.Fatalf("the server decrypted %d client packets", bridge.proxy.Stats().PacketsFromClient)
			}
			for _, unwanted := range []string{"WARNING: 'cipher'", "AUTH_FAILED", "TLS Error"} {
				if strings.Contains(client.output(), unwanted) {
					t.Fatalf("the client logged %q:\n%s", unwanted, client.output())
				}
			}
			for _, want := range []string{"TLSv1.3", "AES-256-GCM"} {
				if !strings.Contains(client.output(), want) {
					t.Fatalf("the client did not log %q:\n%s", want, client.output())
				}
			}

			// an exit from the client ends the session at once
			client.stop()
			waitOvpnCondition(t, 5*time.Second, "the session to close", func() bool {
				return bridge.proxy.SessionCount() == 0
			})
			if transport == OpenVpnTransportUdp && bridge.proxy.Stats().ClientExits != 1 {
				t.Fatalf("client exits = %d", bridge.proxy.Stats().ClientExits)
			}
			if _, ok := tun.attached(); ok {
				t.Fatalf("the closed session's tunnel is still attached")
			}
		})
	}
}

func TestOpenVpnProfileIssue(t *testing.T) {
	pki := newOvpnTestPki(t, OpenVpnProfileTls{Tls13CipherSuite: "TLS_AES_256_GCM_SHA384", Groups: []string{"X25519MLKEM768", "X25519"}})
	var profileId OpenVpnProfileId
	copy(profileId[:], connect.NewId().Bytes())
	for _, transport := range []string{OpenVpnTransportUdp, OpenVpnTransportTcp} {
		profile, err := pki.issuer.IssueProfile(profileId, "edge.example.com", 7134, transport, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if sha256.Sum256(mustOvpnCertDer(t, profile.ClientCertPem)) != profile.CertificateSha256 {
			t.Fatalf("certificate sha256 differs")
		}
		for _, want := range []string{
			"remote edge.example.com 7134\n",
			"tls-version-min 1.3\n",
			"tls-ciphersuites TLS_AES_256_GCM_SHA384\n",
			"tls-groups X25519MLKEM768:X25519\n",
			"data-ciphers AES-256-GCM\n",
			"verify-x509-name urnetwork-openvpn name\n",
			"<tls-crypt-v2>\n-----BEGIN OpenVPN tls-crypt-v2 client key-----",
			"# URnetwork OpenVPN profile " + profileId.String(),
		} {
			if !strings.Contains(profile.Ovpn, want) {
				t.Fatalf("%s profile lacks %q:\n%s", transport, want, profile.Ovpn)
			}
		}
		wantProto := map[string]string{OpenVpnTransportUdp: "proto udp\n", OpenVpnTransportTcp: "proto tcp-client\n"}[transport]
		if !strings.Contains(profile.Ovpn, wantProto) || strings.Count(profile.Ovpn, "proto ") != 1 {
			t.Fatalf("%s profile does not carry exactly %q:\n%s", transport, wantProto, profile.Ovpn)
		}
		if (transport == OpenVpnTransportUdp) != strings.Contains(profile.Ovpn, "explicit-exit-notify 1\n") {
			t.Fatalf("%s profile explicit-exit-notify:\n%s", transport, profile.Ovpn)
		}
		// the key's metadata names the profile
		_, wkc, err := ParseOpenVpnTlsCryptV2ClientKeyPem([]byte(profile.TlsCryptV2KeyPem))
		if err != nil {
			t.Fatal(err)
		}
		_, metadata, err := pki.serverKey.UnwrapClientKey(wkc)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := parseOpenVpnProfileMetadata(metadata); !ok || got != profileId {
			t.Fatalf("metadata names %v %t", got, ok)
		}
	}
	if _, err := pki.issuer.IssueProfile(profileId, "edge.example.com", 7134, "quic", time.Now()); err == nil {
		t.Fatalf("a profile was issued for an unknown transport")
	}
	if _, err := pki.issuer.IssueProfile(profileId, "edge.example.com\nremote evil 1", 7134, OpenVpnTransportUdp, time.Now()); err == nil {
		t.Fatalf("a profile was issued for a server name with a line break")
	}
}

func mustOvpnCertDer(t testing.TB, certPem string) []byte {
	t.Helper()
	cert, err := parseOpenVpnCertificatePem([]byte(certPem))
	if err != nil {
		t.Fatal(err)
	}
	return cert.Raw
}

func TestOpenVpnReplayWindow(t *testing.T) {
	var w ovpnReplayWindow
	for _, id := range []uint64{5, 6, 4, 10, 7} {
		if !w.accept(id) {
			t.Fatalf("id %d refused", id)
		}
	}
	for _, id := range []uint64{5, 6, 4, 10, 7} {
		if w.accept(id) {
			t.Fatalf("replayed id %d accepted", id)
		}
	}
	if !w.accept(10 + 300) {
		t.Fatalf("a far newer id refused")
	}
	if w.accept(10) || w.accept(310-ovpnReplayWindowSize) {
		t.Fatalf("an id outside the window accepted")
	}
	if !w.accept(310 - ovpnReplayWindowSize + 1) {
		t.Fatalf("the oldest id inside the window refused")
	}
	// a shift across word boundaries keeps the bits
	var x ovpnReplayWindow
	x.accept(1000)
	x.accept(1000 - 70)
	x.accept(1000 + 65)
	if x.accept(1000-70) || x.accept(1000) || !x.accept(1000-69) {
		t.Fatalf("bits lost across a shift")
	}
}

func TestOpenVpnReliable(t *testing.T) {
	var r ovpnReliable
	message := func(id uint32) *ovpnControlMessage {
		return &ovpnControlMessage{hasMessageId: true, messageId: id, payload: []byte{byte(id)}}
	}
	if ordered := r.receive(message(1)); len(ordered) != 0 {
		t.Fatalf("an out of order message was delivered")
	}
	ordered := r.receive(message(0))
	if len(ordered) != 2 || ordered[0].messageId != 0 || ordered[1].messageId != 1 {
		t.Fatalf("ordered = %v", ordered)
	}
	if ordered := r.receive(message(1)); len(ordered) != 0 {
		t.Fatalf("a duplicate was delivered")
	}
	if ordered := r.receive(message(2 + ovpnReceiveWindow)); len(ordered) != 0 {
		t.Fatalf("a message beyond the window was taken")
	}
	// everything taken is acked, duplicates too; beyond the window is not
	acks := r.takeAcks(16)
	if fmt.Sprint(acks) != "[1 0]" {
		t.Fatalf("acks = %v", acks)
	}

	r.queue(ovpnOpControlV1, []byte("a"))
	r.queue(ovpnOpControlV1, []byte("b"))
	r.queue(ovpnOpControlV1, []byte("c"))
	for _, m := range r.out {
		m.sent = true
	}
	r.ack(2)
	r.ack(1)
	if len(r.out) != 1 || r.out[0].messageId != 0 || r.out[0].laterAcks != 2 {
		t.Fatalf("out = %+v", r.out[0])
	}
}

func TestOpenVpnKeyMethodParse(t *testing.T) {
	message := make([]byte, 0, 512)
	message = binary.BigEndian.AppendUint32(message, 0)
	message = append(message, 2)
	message = append(message, make([]byte, 48+32+32)...)
	message = appendOvpnString(message, "V4,dev-type tun,tls-client")
	message = binary.BigEndian.AppendUint16(message, 0)
	message = binary.BigEndian.AppendUint16(message, 0)
	message = appendOvpnString(message, "IV_VER=2.6.23\nIV_PROTO=990\nIV_CIPHERS=AES-256-GCM\n")
	for n := range len(message) {
		if _, complete, err := parseOvpnClientKeyMethod(message[:n]); err != nil || complete {
			t.Fatalf("a message cut at %d parsed: complete=%t err=%v", n, complete, err)
		}
	}
	parsed, complete, err := parseOvpnClientKeyMethod(message)
	if err != nil || !complete {
		t.Fatalf("parse: complete=%t err=%v", complete, err)
	}
	if parsed.options != "V4,dev-type tun,tls-client" || parsed.username != "" || !strings.Contains(parsed.peerInfo, "IV_PROTO=990") {
		t.Fatalf("parsed = %+v", parsed)
	}
	info := parseOvpnPeerInfo(parsed.peerInfo)
	if reason := info.refusal(parsed.options); reason != "" {
		t.Fatalf("a 2.6 client refused: %s", reason)
	}
	bad := message[:4]
	bad = append(bad, 1)
	if _, _, err := parseOvpnClientKeyMethod(append(bad, make([]byte, 200)...)); err == nil {
		t.Fatalf("key method 1 parsed")
	}
}

func TestOpenVpnPeerInfoRefusals(t *testing.T) {
	ok := "IV_PROTO=990\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\n"
	for _, c := range []struct {
		peerInfo string
		options  string
		refused  bool
	}{
		{ok, "V4", false},
		// 2.5: no tls-ekm
		{"IV_PROTO=6\nIV_CIPHERS=AES-256-GCM\n", "V4", true},
		{"IV_PROTO=990\nIV_CIPHERS=AES-128-GCM:CHACHA20-POLY1305\n", "V4", true},
		// openvpn 2.7 announces the stubs with no compression set
		{ok + "IV_LZO_STUB=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n", "V4,dev-type tun,tls-client", false},
		{ok + "IV_COMP_STUB=1\n", "V4,dev-type tun,comp-lzo,tls-client", true},
		{ok, "V4,comp-lzo,tls-client", true},
	} {
		got := parseOvpnPeerInfo(c.peerInfo).refusal(c.options)
		if (got != "") != c.refused {
			t.Fatalf("peer info %q options %q: refusal %q", c.peerInfo, c.options, got)
		}
	}
}

func ovpnTestVerb() string {
	if verb := os.Getenv("OPENVPN_TEST_VERB"); verb != "" {
		return verb
	}
	return "4"
}

// Writes the bridge's lines to the test log, with every verbose level on.
type ovpnTestLogger struct {
	t testing.TB
}

func (self ovpnTestLogger) Info(args ...any) { self.t.Log(args...) }
func (self ovpnTestLogger) Infof(format string, args ...any) {
	self.t.Logf(strings.TrimRight(format, "\n"), args...)
}
func (self ovpnTestLogger) Warningf(format string, args ...any) {
	self.t.Logf(strings.TrimRight(format, "\n"), args...)
}
func (self ovpnTestLogger) Errorf(format string, args ...any) {
	self.t.Logf(strings.TrimRight(format, "\n"), args...)
}
func (self ovpnTestLogger) V(level int32) connect.Verbose { return ovpnTestVerbose{self} }

type ovpnTestVerbose struct {
	log ovpnTestLogger
}

func (self ovpnTestVerbose) Enabled() bool    { return true }
func (self ovpnTestVerbose) Info(args ...any) { self.log.Info(args...) }
func (self ovpnTestVerbose) Infof(format string, args ...any) {
	self.log.Infof(format, args...)
}

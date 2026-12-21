package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// A bridge serving on loopback udp and tcp for one test. Its profiles name
// host, which reaches the loopback: 127.0.0.1, or host.docker.internal from
// a container.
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
	udpConns, tcpListeners := listenOvpnTestLoopback(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = proxy.Serve(udpConns, tcpListeners)
	}()
	// the bridge logs to t, so none of its goroutines may outlive the test
	t.Cleanup(func() {
		_ = proxy.CloseAndWait()
		cancel()
		<-done
	})
	return &ovpnTestBridge{
		proxy:   proxy,
		udpPort: udpConns[0].LocalAddr().(*net.UDPAddr).Port,
		tcpPort: tcpListeners[0].Addr().(*net.TCPAddr).Port,
		host:    host,
	}
}

func (self *ovpnTestBridge) port(transport string) int {
	if transport == OpenVpnTransportTcp {
		return self.tcpPort
	}
	return self.udpPort
}

// Listens on udp and tcp on both loopbacks, each protocol on one port number
// in both families, as a proxy host listens on both.
func listenOvpnTestLoopback(t testing.TB) ([]*net.UDPConn, []net.Listener) {
	t.Helper()
	for range 20 {
		udp4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		udp6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: udp4.LocalAddr().(*net.UDPAddr).Port})
		if err != nil {
			udp4.Close()
			continue
		}
		tcp4, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tcp6, err := net.Listen("tcp6", net.JoinHostPort("::1", fmt.Sprint(tcp4.Addr().(*net.TCPAddr).Port)))
		if err != nil {
			udp4.Close()
			udp6.Close()
			tcp4.Close()
			continue
		}
		return []*net.UDPConn{udp4, udp6}, []net.Listener{tcp4, tcp6}
	}
	t.Fatalf("no port free on both loopbacks")
	return nil, nil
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
		Transport:         transport,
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
		// a tap client, and one with fragment
		{ok, "V4,dev-type tap,link-mtu 1559,tun-mtu 1532,proto UDPv4,tls-client", true},
		{ok, "V4,dev-type tun,link-mtu 1541,tun-mtu 1500,proto UDPv4,mtu-dynamic,tls-client", true},
		// the tests' dev null, and a tun client's string as openvpn 2.6 and 3 write it
		{ok, "V4,dev-type null,link-mtu 1541,tun-mtu 1500,proto UDPv4,tls-client", false},
		{ok, "V4,dev-type tun,link-mtu 1521,tun-mtu 1500,proto UDPv4,keysize 256,key-method 2,tls-client", false},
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

// A profile file with one more option line before the inline credentials,
// for a client that differs from the issued profile.
func ovpnWithOption(ovpn string, option string) string {
	return strings.Replace(ovpn, "verb 3\n", "verb 3\n"+option+"\n", 1)
}

// Clients that differ from the profile we hand out are refused: with
// AUTH_FAILED and its reason after TLS, or by TLS itself.
func TestOpenVpnRefusesOtherConfigs(t *testing.T) {
	binary := ovpnClientBinary(t)
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
	for _, c := range []struct {
		name   string
		option string
		// after the harness's own arguments, which set dev null
		args  []string
		want  string
		label string
	}{
		{"cipher", "data-ciphers AES-128-GCM", nil, "AUTH_FAILED,the data cipher must be AES-256-GCM", "client_options"},
		{"compression", "allow-compression asym\ncompress lz4-v2", nil, "AUTH_FAILED,compression is not supported", "client_options"},
		{"tls12", "tls-version-min 1.2\ntls-version-max 1.2", nil, "alert protocol version", "tls"},
		{"fragment", "fragment 1300", nil, "AUTH_FAILED,fragment is not supported", "client_options"},
		{"tap", "", []string{"--dev-type", "tap"}, "AUTH_FAILED,dev tap is not supported", "client_options"},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := bridge.proxy.Stats().Refusals[c.label]
			profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-"+c.name, newOvpnTestTun())
			ovpn := profile.Ovpn
			if c.option != "" {
				ovpn = ovpnWithOption(ovpn, c.option)
			}
			client := runOvpnTestClient(t, binary, ovpn, append([]string{"--hand-window", "5"}, c.args...)...)
			client.waitFor(t, c.want, 20*time.Second)
			if strings.Contains(client.output(), "Initialization Sequence Completed") {
				t.Fatalf("a refused client completed:\n%s", client.output())
			}
			waitOvpnCondition(t, 10*time.Second, "the refusal count", func() bool {
				return before < bridge.proxy.Stats().Refusals[c.label]
			})
			if bridge.proxy.Stats().Established != 0 {
				t.Fatalf("a refused client established a session")
			}
		})
	}
}

// A profile the bridge does not hold, a revoked one included, and a client
// with tls-crypt instead of tls-crypt-v2, get no answer at all; a certificate
// of another profile fails the TLS handshake.
func TestOpenVpnUnknownProfilesGetNoAnswer(t *testing.T) {
	binary := ovpnClientBinary(t)
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)

	t.Run("revoked", func(t *testing.T) {
		profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-revoked", newOvpnTestTun())
		bridge.proxy.RemoveClients(profile.ProfileId)
		before := bridge.proxy.Stats().Refusals["unknown_profile"]
		client := runOvpnTestClient(t, binary, profile.Ovpn, "--hand-window", "3")
		client.waitFor(t, "TLS key negotiation failed", 20*time.Second)
		if strings.Contains(client.output(), "Initial packet from") {
			t.Fatalf("the bridge answered a revoked profile:\n%s", client.output())
		}
		if bridge.proxy.Stats().Refusals["unknown_profile"] <= before {
			t.Fatalf("the revoked profile was not counted")
		}
	})

	t.Run("tls-crypt-v1", func(t *testing.T) {
		profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-v1", newOvpnTestTun())
		dir := t.TempDir()
		keyFile := filepath.Join(dir, "tc.key")
		if out, err := exec.Command(binary, "--genkey", "secret", keyFile).CombinedOutput(); err != nil {
			t.Fatalf("genkey: %v %s", err, out)
		}
		key, err := os.ReadFile(keyFile)
		if err != nil {
			t.Fatal(err)
		}
		start := strings.Index(profile.Ovpn, "<tls-crypt-v2>")
		ovpn := profile.Ovpn[:start] + "<tls-crypt>\n" + string(key) + "</tls-crypt>\n"
		client := runOvpnTestClient(t, binary, ovpn, "--hand-window", "3")
		client.waitFor(t, "TLS key negotiation failed", 20*time.Second)
		if strings.Contains(client.output(), "Initial packet from") {
			t.Fatalf("the bridge answered tls-crypt:\n%s", client.output())
		}
	})

	t.Run("another profile's certificate", func(t *testing.T) {
		a := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-cert-a", newOvpnTestTun())
		b := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-cert-b", newOvpnTestTun())
		// a's tls-crypt-v2 key, which names a, with b's certificate
		start := strings.Index(a.Ovpn, "<cert>")
		end := strings.Index(a.Ovpn, "<tls-crypt-v2>")
		ovpn := a.Ovpn[:start] +
			"<cert>\n" + b.ClientCertPem + "</cert>\n<key>\n" + b.ClientKeyPem + "</key>\n" +
			a.Ovpn[end:]
		before := bridge.proxy.Stats().Refusals["tls"]
		client := runOvpnTestClient(t, binary, ovpn, "--hand-window", "5")
		client.waitFor(t, "TLS", 20*time.Second)
		waitOvpnCondition(t, 10*time.Second, "the tls refusal", func() bool {
			return before < bridge.proxy.Stats().Refusals["tls"]
		})
		if bridge.proxy.Stats().Established != 0 {
			t.Fatalf("a client with another profile's certificate established a session")
		}
	})
}

// Revoking a profile ends its live session with AUTH_FAILED: the client
// stops instead of retrying.
func TestOpenVpnRevokeEndsLiveSession(t *testing.T) {
	binary := ovpnClientBinary(t)
	for _, transport := range []string{OpenVpnTransportUdp, OpenVpnTransportTcp} {
		t.Run(transport, func(t *testing.T) {
			pki := newOvpnTestPki(t, OpenVpnProfileTls{})
			bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
			tun := newOvpnTestTun()
			profile := bridge.addProfile(t, pki, transport, "proxy-live", tun)
			client := runOvpnTestClient(t, binary, profile.Ovpn)
			client.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
			waitOvpnCondition(t, 5*time.Second, "the tunnel's attach", func() bool {
				_, ok := tun.attached()
				return ok
			})

			bridge.proxy.RemoveClients(profile.ProfileId)
			client.waitFor(t, "AUTH_FAILED,this profile was revoked", 10*time.Second)
			if !client.waitExit(10 * time.Second) {
				t.Fatalf("the client did not stop:\n%s", client.output())
			}
			// the tunnel left the device at once
			if _, ok := tun.attached(); ok {
				t.Fatalf("a revoked session's tunnel is still attached")
			}
			waitOvpnCondition(t, 10*time.Second, "the session to close", func() bool {
				return bridge.proxy.SessionCount() == 0
			})
			if bridge.proxy.Stats().Revoked != 1 {
				t.Fatalf("revoked = %d", bridge.proxy.Stats().Revoked)
			}
		})
	}
}

// A proxy removed while its profile is in use: the device cannot open, and
// the session ends with a reason.
func TestOpenVpnClientGoneEndsSession(t *testing.T) {
	binary := ovpnClientBinary(t)
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
	var profileId OpenVpnProfileId
	copy(profileId[:], connect.NewId().Bytes())
	profile, err := pki.issuer.IssueProfile(profileId, "127.0.0.1", bridge.udpPort, OpenVpnTransportUdp, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bridge.proxy.AddClients(&OpenVpnClient{
		ProfileId:         profileId,
		Transport:         OpenVpnTransportUdp,
		CertificateSha256: profile.CertificateSha256,
		ProxyKey:          "proxy-gone",
		Tun: func() (WgTun, error) {
			return nil, fmt.Errorf("open: %w", ErrOpenVpnClientGone)
		},
	})
	client := runOvpnTestClient(t, binary, profile.Ovpn)
	client.waitFor(t, "AUTH_FAILED,this proxy was removed", 30*time.Second)
	if !client.waitExit(10 * time.Second) {
		t.Fatalf("the client did not stop:\n%s", client.output())
	}
}

// Key ids run 1 to 7 and wrap: a client that renegotiates more often than a
// replaced key retires keeps going past the wrap.
func TestOpenVpnClientRenegotiatesPastKeyIdWrap(t *testing.T) {
	binary := ovpnClientBinary(t)
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", func(settings *OpenVpnProxySettings) {
		settings.PingInterval = 1 * time.Second
		settings.PingRestart = 6 * time.Second
		settings.KeyTransitionTimeout = 30 * time.Second
	})
	profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-wrap", newOvpnTestTun())
	client := runOvpnTestClient(t, binary, profile.Ovpn, "--reneg-sec", "1", "--tran-window", "30")
	client.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
	waitOvpnCondition(t, 30*time.Second, "ten renegotiations", func() bool {
		return 10 <= bridge.proxy.Stats().Renegotiations
	})
	time.Sleep(2 * time.Second)
	if strings.Contains(client.output(), "Inactivity timeout") || strings.Contains(client.output(), "SIGUSR1") || strings.Contains(client.output(), "TLS Error") {
		t.Fatalf("the client restarted:\n%s", client.output())
	}
	if bridge.proxy.SessionCount() != 1 || bridge.proxy.Stats().Established != 1 {
		t.Fatalf("stats = %+v", bridge.proxy.Stats())
	}
}

// The client renegotiates its keys (hourly by default; every 2 seconds
// here) and the tunnel goes on through each new key.
func TestOpenVpnClientRenegotiates(t *testing.T) {
	binary := ovpnClientBinary(t)
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", func(settings *OpenVpnProxySettings) {
		settings.PingInterval = 1 * time.Second
		settings.PingRestart = 4 * time.Second
		settings.KeyTransitionTimeout = 2 * time.Second
	})
	profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-reneg", newOvpnTestTun())
	client := runOvpnTestClient(t, binary, profile.Ovpn, "--reneg-sec", "2")
	client.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
	time.Sleep(9 * time.Second)
	if strings.Contains(client.output(), "Inactivity timeout") || strings.Contains(client.output(), "SIGUSR1") || strings.Contains(client.output(), "TLS Error") {
		t.Fatalf("the client restarted:\n%s", client.output())
	}
	if renegotiations := bridge.proxy.Stats().Renegotiations; renegotiations < 3 {
		t.Fatalf("renegotiations = %d:\n%s", renegotiations, client.output())
	}
	if bridge.proxy.SessionCount() != 1 || bridge.proxy.Stats().Established != 1 {
		t.Fatalf("stats = %+v", bridge.proxy.Stats())
	}
}

// Every address attached so far, in order.
func (self *ovpnTestTun) attachedAddrs() []netip.Addr {
	self.lock.Lock()
	defer self.lock.Unlock()
	return slices.Clone(self.attaches)
}

// The receive channel attached now, nil for none.
func (self *ovpnTestTun) attachedReceive() chan []byte {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.receive
}

// A proxy holds one tunnel: a second connection of the same proxy replaces
// the first, which is told to stop rather than come back and flap. Both get
// the proxy's one tunnel address, so its device holds one peer address.
func TestOpenVpnOneTunnelPerProxy(t *testing.T) {
	binary := ovpnClientBinary(t)
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
	tun := newOvpnTestTun()
	first := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-shared", tun)
	second := bridge.addProfile(t, pki, OpenVpnTransportTcp, "proxy-shared", tun)

	firstClient := runOvpnTestClient(t, binary, first.Ovpn)
	firstClient.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
	waitOvpnCondition(t, 5*time.Second, "the first attach", func() bool {
		_, ok := tun.attached()
		return ok
	})
	firstAddr, _ := tun.attached()
	firstReceive := tun.attachedReceive()

	secondClient := runOvpnTestClient(t, binary, second.Ovpn)
	secondClient.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
	firstClient.waitFor(t, "Halt command was pushed by server", 10*time.Second)
	if !firstClient.waitExit(10 * time.Second) {
		t.Fatalf("the replaced client did not stop:\n%s", firstClient.output())
	}
	waitOvpnCondition(t, 5*time.Second, "the second attach", func() bool {
		receive := tun.attachedReceive()
		return receive != nil && receive != firstReceive
	})
	// the replaced session's detach did not undo the new attach
	time.Sleep(500 * time.Millisecond)
	if receive := tun.attachedReceive(); receive == nil || receive == firstReceive {
		t.Fatalf("the second session's tunnel is not attached")
	}
	if addr, _ := tun.attached(); addr != firstAddr {
		t.Fatalf("the second session attached %s, the first %s", addr, firstAddr)
	}
	ifconfig := "ifconfig " + firstAddr.String() + " 255.255.255.252"
	if !strings.Contains(firstClient.output(), ifconfig) || !strings.Contains(secondClient.output(), ifconfig) {
		t.Fatalf("the clients were not both given %s:\n%s\n%s", firstAddr, firstClient.output(), secondClient.output())
	}
	if bridge.proxy.Stats().Replaced != 1 || bridge.proxy.SessionCount() != 1 {
		t.Fatalf("stats = %+v", bridge.proxy.Stats())
	}
}

// A removed proxy's sessions end with a reason and its profiles get no
// answer; another proxy's session goes on.
func TestOpenVpnRemoveProxiesEndsTheirSessions(t *testing.T) {
	binary := ovpnClientBinary(t)
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
	removedTun, keptTun := newOvpnTestTun(), newOvpnTestTun()
	removed := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-removed", removedTun)
	kept := bridge.addProfile(t, pki, OpenVpnTransportTcp, "proxy-kept", keptTun)

	removedClient := runOvpnTestClient(t, binary, removed.Ovpn)
	keptClient := runOvpnTestClient(t, binary, kept.Ovpn)
	removedClient.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
	keptClient.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
	keys := bridge.proxy.SessionProxyKeys()
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"proxy-kept", "proxy-removed"}) {
		t.Fatalf("session proxy keys = %v", keys)
	}

	bridge.proxy.RemoveProxies("proxy-removed")
	removedClient.waitFor(t, "AUTH_FAILED,this proxy was removed", 10*time.Second)
	if !removedClient.waitExit(10 * time.Second) {
		t.Fatalf("the removed proxy's client did not stop:\n%s", removedClient.output())
	}
	if _, ok := removedTun.attached(); ok {
		t.Fatalf("a removed proxy's tunnel is still attached")
	}
	waitOvpnCondition(t, 10*time.Second, "one session left", func() bool {
		return bridge.proxy.SessionCount() == 1
	})
	if keys := bridge.proxy.SessionProxyKeys(); !slices.Equal(keys, []string{"proxy-kept"}) {
		t.Fatalf("session proxy keys = %v", keys)
	}
	if bridge.proxy.ClientCount() != 1 {
		t.Fatalf("clients = %d", bridge.proxy.ClientCount())
	}
	// its profile is unknown now
	before := bridge.proxy.Stats().Refusals["unknown_profile"]
	again := runOvpnTestClient(t, binary, removed.Ovpn, "--hand-window", "3")
	again.waitFor(t, "TLS key negotiation failed", 20*time.Second)
	if bridge.proxy.Stats().Refusals["unknown_profile"] <= before {
		t.Fatalf("the removed proxy's profile was answered")
	}
	select {
	case <-keptClient.exited:
		t.Fatalf("the other proxy's client stopped:\n%s", keptClient.output())
	default:
	}
	if strings.Contains(keptClient.output(), "AUTH_FAILED") {
		t.Fatalf("the other proxy's client was refused:\n%s", keptClient.output())
	}
}

// A proxy's tunnel address is a /30 of 10/8 off the common subnets, and never
// in 10.0.0.0/24, which holds the privacy NAT's reserved list.
func TestOpenVpnTunnelAddrs(t *testing.T) {
	for range 100_000 {
		addr, gateway := newOvpnTunnelAddrs()
		b := addr.As4()
		if b[0] != 10 || (b[1] == 0 && b[2] == 0) || ovpnCommonSubnet(b) {
			t.Fatalf("drew %s", addr)
		}
		if b[3]&0x03 != 2 || gateway.Next() != addr {
			t.Fatalf("drew %s with gateway %s", addr, gateway)
		}
	}
}

// The profile can pin the TLS 1.3 suite: the client then offers only it, and
// the bridge refuses a client that negotiates another.
func TestOpenVpnPinnedTlsSuite(t *testing.T) {
	binary := ovpnClientBinary(t)
	pki := newOvpnTestPki(t, OpenVpnProfileTls{Tls13CipherSuite: "TLS_AES_256_GCM_SHA384"})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", func(settings *OpenVpnProxySettings) {
		settings.Tls13CipherSuite = tls.TLS_AES_256_GCM_SHA384
	})
	profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-pinned", newOvpnTestTun())

	client := runOvpnTestClient(t, binary, profile.Ovpn)
	client.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
	if !strings.Contains(client.output(), "TLS_AES_256_GCM_SHA384") {
		t.Fatalf("the pinned suite was not used:\n%s", client.output())
	}
	client.stop()

	// a client that takes the profile's suite line out offers AES-128 first,
	// which crypto/tls picks
	other := strings.Replace(profile.Ovpn, "tls-ciphersuites TLS_AES_256_GCM_SHA384\n", "", 1)
	client = runOvpnTestClient(t, binary, other, "--hand-window", "5")
	client.waitFor(t, "AUTH_FAILED,the TLS cipher suite must be TLS_AES_256_GCM_SHA384", 20*time.Second)
	if bridge.proxy.Stats().Refusals["tls_suite"] != 1 {
		t.Fatalf("refusals = %v", bridge.proxy.Stats().Refusals)
	}
}

// The bridge's key exchange groups (the owner's choice): with X25519 allowed,
// a client without ML-KEM still connects; with X25519MLKEM768 alone it cannot.
// The client is crypto/tls over the reference control channel, which offers
// exactly the groups it is given on every host. The real openvpn client
// offers X25519MLKEM768 only when its TLS library has it, so it runs the same
// cases in TestOpenVpnClientKeyExchangeClassical and, where it can,
// TestOpenVpnClientKeyExchangeHybrid.
func TestOpenVpnKeyExchangeGroups(t *testing.T) {
	both := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	hybridOnly := []tls.CurveID{tls.X25519MLKEM768}
	for _, c := range []struct {
		server []tls.CurveID
		client []tls.CurveID
		// the group negotiated, or "" for a refused handshake
		group string
	}{
		{server: both, client: both, group: "X25519MLKEM768"},
		{server: both, client: []tls.CurveID{tls.X25519}, group: "X25519"},
		{server: hybridOnly, client: both, group: "X25519MLKEM768"},
		{server: hybridOnly, client: []tls.CurveID{tls.X25519}, group: ""},
	} {
		pki := newOvpnTestPki(t, OpenVpnProfileTls{})
		bridge := newOvpnTestBridge(t, pki, "127.0.0.1", func(settings *OpenVpnProxySettings) {
			settings.CurvePreferences = c.server
		})
		profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-groups", newOvpnTestTun())
		_, tlsConn := newOvpnReferenceClient(t, bridge, profile, c.client)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		err := tlsConn.HandshakeContext(ctx)
		cancel()
		if c.group == "" {
			if err == nil {
				t.Fatalf("server %v, client %v: a client without the group completed a handshake with %s", c.server, c.client, tlsConn.ConnectionState().CurveID)
			}
			// the server's handshake_failure alert, as OpenSSL reports it
			// ("SSL alert number 40")
			if !strings.Contains(err.Error(), "handshake failure") {
				t.Fatalf("server %v, client %v: refused with %v, not a handshake failure", c.server, c.client, err)
			}
			waitOvpnCondition(t, 10*time.Second, "the refusal to be counted", func() bool {
				return bridge.proxy.Stats().Refusals["tls"] == 1
			})
			if stats := bridge.proxy.Stats(); len(stats.KeyExchanges) != 0 || stats.Established != 0 {
				t.Fatalf("server %v, client %v: key exchanges = %v, established = %d", c.server, c.client, stats.KeyExchanges, stats.Established)
			}
			continue
		}
		if err != nil {
			t.Fatalf("server %v, client %v: handshake: %v", c.server, c.client, err)
		}
		if got := tlsConn.ConnectionState().CurveID.String(); got != c.group {
			t.Fatalf("server %v, client %v: the client negotiated %s, want %s", c.server, c.client, got, c.group)
		}
		waitOvpnCondition(t, 10*time.Second, "the handshake to be counted", func() bool {
			return 0 < len(bridge.proxy.Stats().KeyExchanges)
		})
		if got := bridge.proxy.Stats().KeyExchanges; len(got) != 1 || got[c.group] != 1 {
			t.Fatalf("server %v, client %v: key exchanges = %v", c.server, c.client, got)
		}
	}
}

// Whether the openvpn client can offer the key exchange group. The client
// runs the profile's settings offering that group alone, against a udp socket
// of this test's own, never the bridge. A client whose TLS library lacks the
// group stops when it sets its groups at startup, before it sends anything
// (OpenSSL before 3.5 lacks X25519MLKEM768: "Failed to set allowed TLS group
// list"), or warns that the group is unknown and leaves it out; a client that
// has it sends its first reset. So a server's refusal can never read as a
// missing group. The other result is the client's log.
func ovpnClientOffersGroup(t testing.TB, binary string, pki *ovpnTestPki, group string) (bool, string) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var profileId OpenVpnProfileId
	copy(profileId[:], connect.NewId().Bytes())
	profile, err := pki.issuer.IssueProfile(profileId, "127.0.0.1", conn.LocalAddr().(*net.UDPAddr).Port, OpenVpnTransportUdp, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	client := runOvpnTestClient(t, binary, ovpnWithOption(profile.Ovpn, "tls-groups "+group))
	defer client.stop()
	// the first datagram's opcode: P_CONTROL_HARD_RESET_CLIENT_V3 (10); closed
	// with none at the read deadline
	firstOpcodes := make(chan byte, 1)
	go func() {
		defer close(firstOpcodes)
		b := make([]byte, 2048)
		if n, _, err := conn.ReadFromUDP(b); err == nil && 0 < n {
			firstOpcodes <- b[0] >> 3
		}
	}()
	var opcode byte
	var sent bool
	select {
	case opcode, sent = <-firstOpcodes:
	case <-client.exited:
		// what it sent before it exited is queued already
		if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		opcode, sent = <-firstOpcodes
	}
	if !sent {
		select {
		case <-client.exited:
			return false, client.output()
		default:
			t.Fatalf("the openvpn client offering %s neither sent a reset nor exited in 20s:\n%s", group, client.output())
		}
	}
	if opcode != 10 {
		t.Fatalf("the openvpn client offering %s sent opcode %d first, not its reset:\n%s", group, opcode, client.output())
	}
	return !strings.Contains(client.output(), "unknown curve/group specified: "+group), client.output()
}

// The real openvpn client offering X25519 alone: it connects when X25519 is
// allowed, and is refused by TLS when X25519MLKEM768 alone is.
func TestOpenVpnClientKeyExchangeClassical(t *testing.T) {
	binary := ovpnClientBinary(t)
	for _, c := range []struct {
		server   []tls.CurveID
		connects bool
	}{
		{server: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, connects: true},
		{server: []tls.CurveID{tls.X25519MLKEM768}, connects: false},
	} {
		pki := newOvpnTestPki(t, OpenVpnProfileTls{})
		bridge := newOvpnTestBridge(t, pki, "127.0.0.1", func(settings *OpenVpnProxySettings) {
			settings.CurvePreferences = c.server
		})
		profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-groups", newOvpnTestTun())
		client := runOvpnTestClient(t, binary, ovpnWithOption(profile.Ovpn, "tls-groups X25519"), "--hand-window", "5")
		if c.connects {
			client.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
			if got := bridge.proxy.Stats().KeyExchanges; len(got) != 1 || got["X25519"] != 1 {
				t.Fatalf("server %v: key exchanges = %v", c.server, got)
			}
		} else {
			client.waitFor(t, "TLS Error", 20*time.Second)
			if bridge.proxy.Stats().Established != 0 {
				t.Fatalf("server %v: a client without the group connected", c.server)
			}
		}
		client.stop()
	}
}

// The real openvpn client offering X25519MLKEM768 first: the bridge takes it,
// with or without X25519 allowed. Only a client whose TLS library cannot offer
// the group skips, as ovpnClientOffersGroup shows before the bridge is
// involved; any refusal after that fails.
func TestOpenVpnClientKeyExchangeHybrid(t *testing.T) {
	binary := ovpnClientBinary(t)
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	// the probe itself works: every client offers X25519
	if ok, output := ovpnClientOffersGroup(t, binary, pki, "X25519"); !ok {
		t.Fatalf("the openvpn client offering X25519 did not send its reset:\n%s", output)
	}
	if ok, output := ovpnClientOffersGroup(t, binary, pki, "X25519MLKEM768"); !ok {
		lines := []string{}
		for line := range strings.SplitSeq(output, "\n") {
			if strings.Contains(line, "library versions") || strings.Contains(line, "X25519MLKEM768") || strings.Contains(line, "fatal") {
				lines = append(lines, strings.TrimSpace(line))
			}
		}
		t.Skipf("%s cannot offer X25519MLKEM768: its TLS library lacks the group (OpenSSL has it from 3.5); the bridge's hybrid groups are covered by TestOpenVpnKeyExchangeGroups:\n%s", binary, strings.Join(lines, "\n"))
	}
	for _, server := range [][]tls.CurveID{
		{tls.X25519MLKEM768, tls.X25519},
		{tls.X25519MLKEM768},
	} {
		bridge := newOvpnTestBridge(t, pki, "127.0.0.1", func(settings *OpenVpnProxySettings) {
			settings.CurvePreferences = server
		})
		profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-groups", newOvpnTestTun())
		client := runOvpnTestClient(t, binary, ovpnWithOption(profile.Ovpn, "tls-groups X25519MLKEM768:X25519"), "--hand-window", "5")
		client.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
		if got := bridge.proxy.Stats().KeyExchanges; len(got) != 1 || got["X25519MLKEM768"] != 1 {
			t.Fatalf("server %v: key exchanges = %v", server, got)
		}
		client.stop()
	}
}

// The bridge serves udp and tcp over ipv6 as over ipv4.
func TestOpenVpnClientConnectsOverIpv6(t *testing.T) {
	binary := ovpnClientBinary(t)
	for _, transport := range []string{OpenVpnTransportUdp, OpenVpnTransportTcp} {
		t.Run(transport, func(t *testing.T) {
			pki := newOvpnTestPki(t, OpenVpnProfileTls{})
			bridge := newOvpnTestBridge(t, pki, "::1", nil)
			profile := bridge.addProfile(t, pki, transport, "proxy-ipv6", newOvpnTestTun())
			client := runOvpnTestClient(t, binary, profile.Ovpn)
			client.waitFor(t, "Initialization Sequence Completed", 30*time.Second)
			if !strings.Contains(client.output(), "AF_INET6") {
				t.Fatalf("the client did not use ipv6:\n%s", client.output())
			}
		})
	}
}

// A client's hard reset, built from a profile's tls-crypt-v2 key as a client
// builds it: the reset packet, wrapped, with the WKc appended.
func ovpnTestReset(t testing.TB, profile *OpenVpnIssuedProfile, sessionId ovpnSessionId) []byte {
	t.Helper()
	return ovpnTestResetWithPacketId(t, profile, sessionId, 0x0f000001)
}

func ovpnTestResetWithPacketId(t testing.TB, profile *OpenVpnIssuedProfile, sessionId ovpnSessionId, packetId uint32) []byte {
	t.Helper()
	kc, wkc, err := ParseOpenVpnTlsCryptV2ClientKeyPem([]byte(profile.TlsCryptV2KeyPem))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := newOvpnTlsCryptKeys(kc, false)
	if err != nil {
		t.Fatal(err)
	}
	packet := keys.wrap(ovpnTlsCryptHeader{
		header:    ovpnHeader(ovpnOpHardResetClientV3, 0),
		sessionId: sessionId,
		packetId:  packetId,
		netTime:   uint32(time.Now().Unix()),
	}, appendOvpnControlMessage(nil, &ovpnControlMessage{hasMessageId: true, messageId: 0}))
	return append(packet, wkc...)
}

// Whether the bridge answers a packet sent from a socket of its own.
func ovpnTestAnswered(t testing.TB, port int, packet []byte) bool {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	return err == nil && 0 < n && ovpnOpcode(buf[0]) == ovpnOpHardResetServerV2
}

// Junk that does not authenticate spends no new session budget; a captured
// reset replayed from another address gets no answer.
func TestOpenVpnResetBudgetsCountOnlyAuthenticatedResets(t *testing.T) {
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", func(settings *OpenVpnProxySettings) {
		settings.NewSessionsPerSecond = 0.001
		settings.NewSessionsBurst = 2
	})
	profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-budget", newOvpnTestTun())

	junk := ovpnTestReset(t, profile, ovpnSessionId{9})
	junk[len(junk)-40] ^= 0xff
	for range 10 {
		if ovpnTestAnswered(t, bridge.udpPort, junk) {
			t.Fatalf("junk was answered")
		}
	}
	if bridge.proxy.Stats().Refusals["bad_packet"] < 10 {
		t.Fatalf("refusals = %v", bridge.proxy.Stats().Refusals)
	}

	reset := ovpnTestReset(t, profile, ovpnSessionId{1, 2, 3, 4, 5, 6, 7, 8})
	if !ovpnTestAnswered(t, bridge.udpPort, reset) {
		t.Fatalf("a valid reset after the junk was not answered")
	}
	// the same reset from another address (a new socket's port)
	if ovpnTestAnswered(t, bridge.udpPort, reset) {
		t.Fatalf("a replayed reset was answered")
	}
	if bridge.proxy.Stats().Refusals["replay"] != 1 {
		t.Fatalf("refusals = %v", bridge.proxy.Stats().Refusals)
	}
	// a second real one fits the burst of 2; a third does not
	if !ovpnTestAnswered(t, bridge.udpPort, ovpnTestReset(t, profile, ovpnSessionId{2})) {
		t.Fatalf("the second reset was not answered")
	}
	if ovpnTestAnswered(t, bridge.udpPort, ovpnTestReset(t, profile, ovpnSessionId{3})) {
		t.Fatalf("a reset over the budget was answered")
	}
}

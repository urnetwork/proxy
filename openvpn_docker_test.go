package proxy

import (
	"bytes"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A real openvpn client in a linux container, with a tun device, routes and
// traffic, takes the profile exactly as issued. Needs docker; run with
// OPENVPN_DOCKER_TEST=1. The images are OPENVPN_DOCKER_IMAGE, a comma
// separated list, by default one built from alpine:3.23 with
// `apk add openvpn iputils-ping` (openvpn 2.6.23, OpenSSL 3.5):
//
//	printf 'FROM alpine:3.23\nRUN apk add --no-cache openvpn iputils-ping\n' |
//	    docker build -t urnetwork-openvpn-test:alpine-3.23 -
//
// and, for a 2.6 on OpenSSL 3.0, without the post-quantum group, Debian 12's
// current package (openvpn 2.6.14-0+deb12u3, OpenSSL 3.0.22):
//
//	printf 'FROM debian:12\nRUN apt-get update && apt-get install -y --no-install-recommends openvpn iputils-ping iproute2\n' |
//	    docker build -t urnetwork-openvpn-test:debian-12 -
func ovpnDockerImages(t *testing.T) (docker string, images []string) {
	t.Helper()
	if os.Getenv("OPENVPN_DOCKER_TEST") == "" {
		t.Skip("set OPENVPN_DOCKER_TEST=1 to run openvpn in a linux container")
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("no docker")
	}
	for _, image := range strings.Split(os.Getenv("OPENVPN_DOCKER_IMAGE"), ",") {
		if image = strings.TrimSpace(image); image != "" {
			images = append(images, image)
		}
	}
	if len(images) == 0 {
		images = []string{"urnetwork-openvpn-test:alpine-3.23"}
	}
	return docker, images
}

// Connects in the container, reports the tunnel's address, routes and mtu,
// pings an address through the tunnel, exits, and prints the client's log.
const ovpnDockerScript = `
cat > /tmp/client.ovpn
openvpn --config /tmp/client.ovpn --verb 3 > /tmp/client.log 2>&1 &
pid=$!
for i in $(seq 1 80); do
  grep -q "Initialization Sequence Completed" /tmp/client.log && break
  grep -q "Exiting due to fatal error" /tmp/client.log && break
  sleep 0.25
done
ip -4 addr show tun0 2>/dev/null | sed -n 's/.*inet \([0-9.\/]*\).*/TUN_ADDR \1/p'
cat /sys/class/net/tun0/mtu 2>/dev/null | sed 's/^/TUN_MTU /'
ip route | sed 's/^/ROUTE /'
if ping -c 3 -W 2 203.0.113.7 > /tmp/ping.log 2>&1; then echo PING_OK; else echo PING_FAIL; fi
kill -TERM $pid
wait $pid
sed 's/^/LOG /' /tmp/client.log
sed 's/^/PING /' /tmp/ping.log
`

// The name the container reaches the test bridge's loopback by.
const ovpnDockerHost = "ovpn-test-host"

// The host's ipv4 address as containers reach it (Docker's host-gateway).
func ovpnDockerHostIpv4(t *testing.T, docker string, image string) string {
	t.Helper()
	out, err := exec.Command(docker, "run", "--rm", "--add-host", ovpnDockerHost+":host-gateway", image, "cat", "/etc/hosts").CombinedOutput()
	if err != nil {
		t.Fatalf("docker: %v %s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if 2 <= len(fields) && fields[1] == ovpnDockerHost {
			if addr, err := netip.ParseAddr(fields[0]); err == nil && addr.Is4() {
				return addr.String()
			}
		}
	}
	t.Fatalf("no ipv4 host-gateway in:\n%s", out)
	return ""
}

func runOvpnDockerClient(t *testing.T, docker string, image string, ovpn string) string {
	t.Helper()
	cmd := exec.Command(docker, "run", "--rm", "-i",
		"--cap-add", "NET_ADMIN",
		"--device", "/dev/net/tun",
		// the host by its ipv4 address: glibc takes an ipv6 address first,
		// and Docker Desktop does not carry udp over ipv6 to the host
		"--add-host", ovpnDockerHost+":"+ovpnDockerHostIpv4(t, docker, image),
		image, "sh", "-c", ovpnDockerScript,
	)
	cmd.Stdin = strings.NewReader(ovpn)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(90 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("the container did not finish:\n%s", out.String())
	}
	return out.String()
}

func ovpnDockerLine(output string, prefix string) string {
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, prefix+" ") {
			return strings.TrimPrefix(line, prefix+" ")
		}
	}
	return ""
}

func TestOpenVpnLinuxClientTraffic(t *testing.T) {
	docker, images := ovpnDockerImages(t)
	for _, image := range images {
		for _, transport := range []string{OpenVpnTransportUdp, OpenVpnTransportTcp} {
			t.Run(image+"/"+transport, func(t *testing.T) {
				testOpenVpnLinuxClientTraffic(t, docker, image, transport)
			})
		}
	}
}

func testOpenVpnLinuxClientTraffic(t *testing.T, docker string, image string, transport string) {
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, ovpnDockerHost, nil)
	tun := newOvpnTestTun()
	profile := bridge.addProfile(t, pki, transport, "proxy-linux", tun)
	output := runOvpnDockerClient(t, docker, image, profile.Ovpn)

	if !strings.Contains(output, "PING_OK") {
		t.Fatalf("no echo through the tunnel:\n%s", output)
	}
	attached := tun.attachedAddrs()
	if len(attached) == 0 {
		t.Fatalf("the tunnel never attached:\n%s", output)
	}
	// the client's tun has the address the device was attached with:
	// the address its source NAT rewrites
	tunAddr := ovpnDockerLine(output, "TUN_ADDR")
	if tunAddr != attached[0].String()+"/30" {
		t.Fatalf("tun0 is %q, the device attached %s:\n%s", tunAddr, attached[0], output)
	}
	if mtu := ovpnDockerLine(output, "TUN_MTU"); mtu != "1280" {
		t.Fatalf("tun0 mtu %q:\n%s", mtu, output)
	}
	for _, route := range []string{"ROUTE 0.0.0.0/1 via", "ROUTE 128.0.0.0/1 via"} {
		if !strings.Contains(output, route) {
			t.Fatalf("no %q route:\n%s", route, output)
		}
	}
	// every packet the device got came from the tunnel's address and
	// went to the address pinged
	packets := tun.sentPackets()
	echoes := 0
	for _, packet := range packets {
		if len(packet) < 20 || packet[0]>>4 != 4 {
			t.Fatalf("a non IPv4 packet reached the device")
		}
		if netip.AddrFrom4([4]byte(packet[12:16])) != attached[0] {
			t.Fatalf("a packet from %s reached the device", netip.AddrFrom4([4]byte(packet[12:16])))
		}
		if packet[9] == 1 && netip.AddrFrom4([4]byte(packet[16:20])) == netip.MustParseAddr("203.0.113.7") {
			echoes += 1
		}
	}
	if echoes < 3 {
		t.Fatalf("%d echo requests reached the device", echoes)
	}
	for _, unwanted := range []string{"AUTH_FAILED", "TLS Error", "Options error"} {
		if strings.Contains(output, unwanted) {
			t.Fatalf("the client logged %q:\n%s", unwanted, output)
		}
	}
	waitOvpnCondition(t, 10*time.Second, "the session to close", func() bool {
		return bridge.proxy.SessionCount() == 0
	})
	t.Logf("key exchanges %v, suites %v", bridge.proxy.Stats().KeyExchanges, bridge.proxy.Stats().CipherSuites)
	if os.Getenv("OPENVPN_TEST_SHOW") != "" {
		t.Logf("client:\n%s", output)
	}
}

// Records the OpenVPN crypto vectors of openvpn_crypto_parity_test.go from two
// real openvpn processes on the loopback:
//
//	go run ./testdata/openvpn/capture -out testdata/openvpn/openvpn-vectors.json
//
// It needs openvpn 2.6 or later (linked with OpenSSL) and a C compiler. The
// tests do not: they read the recorded file. Every key is made for the run and
// protects nothing.
//
// A client (tls-crypt-v2, TLS 1.3, AES-256-GCM, keys from the TLS exporter)
// talks to a server through a relay that records the datagrams. Both use no
// tun device (`--dev null`); the data packets are keepalives, option messages
// and the differently sized probes of --mtu-test. shim/exporter_shim.c, preloaded
// into both, records the exporter's secret and output. A second, shorter session
// without tls-crypt gives control packets in the clear.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const ekmLabel = "EXPORTER-OpenVPN-datakeys"

// What two openvpn 2.6 ends xor into Kc for the control packets of every key
// after the first.
const dynamicTlsCryptLabel = "EXPORTER-OpenVPN-dynamic-tls-crypt"

// data packets kept of each direction and key id
const maxDataPackets = 10

type clientKey struct {
	// what --genkey was given; none means openvpn's default, a timestamp
	UserMetadata []byte `json:"user_metadata,omitempty"`
	Pem          string `json:"pem"`
}

type dataKeySource struct {
	ExporterSecret string `json:"exporter_secret"`
	KeyMaterial    string `json:"key_material"`
}

type capturedPacket struct {
	FromClient bool   `json:"from_client"`
	Data       []byte `json:"data"`
}

type vectors struct {
	Source       string          `json:"source"`
	ServerKeyPem string          `json:"server_key_pem"`
	ClientKeys   []clientKey     `json:"client_keys"`
	KeyLabel     string          `json:"key_label"`
	Keys         []dataKeySource `json:"keys"`
	// the output of dynamicTlsCryptLabel
	DynamicTlsCrypt string           `json:"dynamic_tls_crypt"`
	Packets         []capturedPacket `json:"packets"`
	PlainPackets    []capturedPacket `json:"plain_packets"`
}

func main() {
	out := flag.String("out", "", "the vector file to write")
	openvpn := flag.String("openvpn", "openvpn", "the openvpn binary")
	shim := flag.String("shim", "testdata/openvpn/capture/shim/exporter_shim.c", "the preloaded shim's source")
	flag.Parse()
	if *out == "" {
		log.Fatal("-out is required")
	}
	dir, err := os.MkdirTemp("", "openvpn-capture")
	check(err)
	defer os.RemoveAll(dir)
	path := func(name string) string { return filepath.Join(dir, name) }

	run("cc", "-shared", "-fPIC", "-O1", "-Wall", "-o", path("shim.so"), *shim, "-ldl")
	writeCertificates(dir)

	v := &vectors{KeyLabel: ekmLabel}
	// openvpn exits 1 after --version
	version, _ := exec.Command(*openvpn, "--version").Output()
	lines := strings.SplitN(string(version), "\n", 3)
	v.Source = strings.TrimSpace(lines[0]) + "; " + strings.TrimSpace(lines[1])

	run(*openvpn, "--genkey", "tls-crypt-v2-server", path("server-v2.pem"))
	v.ServerKeyPem = read(path("server-v2.pem"))
	longest := make([]byte, 733)
	for i := range longest {
		longest[i] = byte(i * 7)
	}
	for i, metadata := range [][]byte{nil, {0x00}, []byte("urnetwork-test-metadata"), longest[:255], longest} {
		keyPath := path(fmt.Sprintf("client-v2-%d.pem", i))
		args := []string{"--tls-crypt-v2", path("server-v2.pem"), "--genkey", "tls-crypt-v2-client", keyPath}
		if metadata != nil {
			args = append(args, base64.StdEncoding.EncodeToString(metadata))
		}
		run(*openvpn, args...)
		v.ClientKeys = append(v.ClientKeys, clientKey{UserMetadata: metadata, Pem: read(keyPath)})
	}

	var counts map[string]int
	v.Packets, counts = record(*openvpn, dir, "session",
		[]string{"--tls-crypt-v2", path("server-v2.pem"), "--mtu-test", "--reneg-sec", "12"},
		[]string{"--tls-crypt-v2", path("client-v2-2.pem"), "--mtu-test", "--reneg-sec", "12"},
		// until the first renegotiated key has carried data both ways
		func(counts map[string]int) bool {
			return 4 <= counts["client=true key=1"] && 4 <= counts["client=false key=1"]
		})
	// the control channel of a session without tls-crypt
	plain, _ := record(*openvpn, dir, "plain", nil, nil, func(counts map[string]int) bool {
		return 1 <= counts["client=true key=0"] && 1 <= counts["client=false key=0"]
	})
	for _, packet := range plain {
		if packet.Data[0]>>3 != 9 {
			v.PlainPackets = append(v.PlainPackets, packet)
		}
	}

	var clientKeys []dataKeySource
	var clientDynamic string
	v.Keys, v.DynamicTlsCrypt = readKeys(path("session-server.secrets"))
	clientKeys, clientDynamic = readKeys(path("session-client.secrets"))
	if v.DynamicTlsCrypt == "" || v.DynamicTlsCrypt != clientDynamic {
		log.Fatal("the two ends have no common dynamic tls-crypt key")
	}
	// each end derived the same keys
	for i := range min(len(v.Keys), len(clientKeys)) {
		if v.Keys[i] != clientKeys[i] {
			log.Fatalf("the two ends derived different keys %d", i)
		}
	}
	encoded, err := json.MarshalIndent(v, "", " ")
	check(err)
	check(os.WriteFile(*out, append(encoded, '\n'), 0o644))
	fmt.Printf("%s: %d keys, %d packets, data %v, %d plain packets\n", *out, len(v.Keys), len(v.Packets), counts, len(v.PlainPackets))
}

// Runs a server and a client until the data packets recorded of each direction
// and key id are enough, and returns the datagrams between them.
func record(openvpn string, dir string, name string, serverArgs []string, clientArgs []string, enough func(counts map[string]int) bool) ([]capturedPacket, map[string]int) {
	path := func(name string) string { return filepath.Join(dir, name) }
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	relay, err := net.ListenUDP("udp4", loopback)
	check(err)
	defer relay.Close()
	serverSide, err := net.ListenUDP("udp4", loopback)
	check(err)
	defer serverSide.Close()
	reserved, err := net.ListenUDP("udp4", loopback)
	check(err)
	serverAddr := reserved.LocalAddr().(*net.UDPAddr)
	reserved.Close()

	common := []string{
		"--dev", "null", "--proto", "udp4", "--ca", path("ca.pem"), "--tls-version-min", "1.3",
		"--data-ciphers", "AES-256-GCM", "--cipher", "AES-256-GCM", "--ping", "1", "--verb", "4",
	}
	serverArgs = append(append([]string{
		"--tls-server", "--dh", "none", "--local", "127.0.0.1", "--lport", fmt.Sprint(serverAddr.Port),
		"--cert", path("server.pem"), "--key", path("server.key"),
	}, common...), serverArgs...)
	clientArgs = append(append([]string{
		"--tls-client", "--nobind", "--remote", "127.0.0.1", fmt.Sprint(relay.LocalAddr().(*net.UDPAddr).Port),
		"--cert", path("client.pem"), "--key", path("client.key"),
	}, common...), clientArgs...)
	server := start(openvpn, dir, name+"-server", serverArgs)
	client := start(openvpn, dir, name+"-client", clientArgs)

	var lock sync.Mutex
	var clientAddr *net.UDPAddr
	var packets []capturedPacket
	counts := map[string]int{}
	keep := func(fromClient bool, b []byte) {
		lock.Lock()
		defer lock.Unlock()
		if b[0]>>3 == 9 {
			group := fmt.Sprintf("client=%t key=%d", fromClient, b[0]&7)
			if counts[group] == maxDataPackets {
				return
			}
			counts[group]++
		}
		packets = append(packets, capturedPacket{FromClient: fromClient, Data: append([]byte(nil), b...)})
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := relay.ReadFromUDP(b)
			if err != nil {
				return
			}
			lock.Lock()
			clientAddr = from
			lock.Unlock()
			keep(true, b[:n])
			serverSide.WriteToUDP(b[:n], serverAddr)
		}
	}()
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := serverSide.Read(b)
			if err != nil {
				return
			}
			keep(false, b[:n])
			lock.Lock()
			to := clientAddr
			lock.Unlock()
			relay.WriteToUDP(b[:n], to)
		}
	}()

	done := func() bool {
		lock.Lock()
		defer lock.Unlock()
		return enough(counts)
	}
	for end := time.Now().Add(60 * time.Second); !done() && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	client.Process.Kill()
	server.Process.Kill()
	client.Wait()
	server.Wait()
	lock.Lock()
	defer lock.Unlock()
	if !enough(counts) {
		log.Fatalf("%s: not enough data packets: %v\nserver:\n%s\nclient:\n%s", name, counts, read(path(name+"-server.log")), read(path(name+"-client.log")))
	}
	return packets, counts
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func run(name string, args ...string) {
	if output, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		log.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, output)
	}
}

func read(path string) string {
	b, err := os.ReadFile(path)
	check(err)
	return string(b)
}

func start(openvpn string, dir string, name string, args []string) *exec.Cmd {
	logFile, err := os.Create(filepath.Join(dir, name+".log"))
	check(err)
	command := exec.Command(openvpn, args...)
	command.Stdout = logFile
	command.Stderr = logFile
	command.Env = append(os.Environ(),
		"LD_PRELOAD="+filepath.Join(dir, "shim.so"),
		"OVPN_CAPTURE_SECRETS="+filepath.Join(dir, name+".secrets"),
	)
	check(command.Start())
	return command
}

// The exporter secret and data channel keying material of each key, in order,
// and the dynamic tls-crypt output of the first.
func readKeys(path string) (keys []dataKeySource, dynamicTlsCrypt string) {
	f, err := os.Open(path)
	check(err)
	defer f.Close()
	var secrets, materials []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		switch {
		case fields[0] == "EXPORTER_SECRET":
			secrets = append(secrets, strings.ToLower(fields[1]))
		case fields[0] == "EKM" && fields[1] == ekmLabel:
			if _, err := hex.DecodeString(fields[2]); err != nil {
				log.Fatal(err)
			}
			materials = append(materials, fields[2])
		case fields[0] == "EKM" && fields[1] == dynamicTlsCryptLabel && dynamicTlsCrypt == "":
			dynamicTlsCrypt = fields[2]
		}
	}
	check(scanner.Err())
	if len(secrets) < len(materials) {
		log.Fatalf("%d exporter secrets for %d keys", len(secrets), len(materials))
	}
	keys = make([]dataKeySource, len(materials))
	for i := range materials {
		keys[i] = dataKeySource{ExporterSecret: secrets[i], KeyMaterial: materials[i]}
	}
	return keys, dynamicTlsCrypt
}

func writeCertificates(dir string) {
	notBefore := time.Now().Add(-time.Hour)
	var caCert *x509.Certificate
	var caKey *ecdsa.PrivateKey
	for i, name := range []string{"ca", "server", "client"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		check(err)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: "openvpn-vector-" + name},
			NotBefore:    notBefore,
			NotAfter:     notBefore.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		parent, signer := caCert, caKey
		if caCert == nil {
			template.IsCA = true
			template.BasicConstraintsValid = true
			template.KeyUsage = x509.KeyUsageCertSign
			template.ExtKeyUsage = nil
			parent, signer = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
		check(err)
		keyDer, err := x509.MarshalPKCS8PrivateKey(key)
		check(err)
		write := func(suffix string, blockType string, der []byte) {
			check(os.WriteFile(filepath.Join(dir, name+suffix), pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600))
		}
		write(".pem", "CERTIFICATE", der)
		write(".key", "PRIVATE KEY", keyDer)
		if caCert == nil {
			caCert, err = x509.ParseCertificate(der)
			check(err)
			caKey = key
		}
	}
}

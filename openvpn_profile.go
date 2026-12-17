package proxy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// The profiles of the OpenVPN bridge (openvpn.go), and the certificates and
// keys behind them. The api issues a profile with the CA key and the
// tls-crypt-v2 server key; a proxy host serves it with the CA certificate,
// the server certificate and the tls-crypt-v2 server key. None of these is in
// a repository: the vault holds them (server proxy/OPENVPN.md).

// The name in the server certificate that every profile verifies
// (`verify-x509-name urnetwork-openvpn name`).
const OpenVpnServerName = "urnetwork-openvpn"

// The transports a profile may use.
const (
	OpenVpnTransportUdp = "udp"
	OpenVpnTransportTcp = "tcp"
)

func ValidOpenVpnTransport(transport string) bool {
	return transport == OpenVpnTransportUdp || transport == OpenVpnTransportTcp
}

// The TLS settings a profile file pins, which the bridge enforces: a TLS 1.3
// suite, when one is pinned, and the key exchange groups, when they are.
type OpenVpnProfileTls struct {
	// e.g. TLS_AES_256_GCM_SHA384; empty offers the client's default suites
	Tls13CipherSuite string
	// e.g. X25519MLKEM768:X25519; empty offers the client's default groups
	Groups []string
}

// A new profile: the file, and its parts for routers that take them one by
// one. Shown once; the issuer keeps none of the secrets.
type OpenVpnIssuedProfile struct {
	ProfileId         OpenVpnProfileId
	Ovpn              string
	CaCertPem         string
	ClientCertPem     string
	ClientKeyPem      string
	TlsCryptV2KeyPem  string
	CertificateSha256 [32]byte
	NotAfter          time.Time
}

// Issues profiles: it holds the CA and the tls-crypt-v2 server key.
type OpenVpnIssuer struct {
	caCert              *x509.Certificate
	caCertPem           []byte
	caKey               crypto.Signer
	tlsCryptV2ServerKey *OpenVpnTlsCryptV2ServerKey
	tls                 OpenVpnProfileTls
}

func NewOpenVpnIssuer(caCertPem []byte, caKeyPem []byte, tlsCryptV2ServerKeyPem []byte, profileTls OpenVpnProfileTls) (*OpenVpnIssuer, error) {
	caCert, err := parseOpenVpnCertificatePem(caCertPem)
	if err != nil {
		return nil, fmt.Errorf("openvpn ca certificate: %w", err)
	}
	if !caCert.IsCA {
		return nil, errors.New("openvpn ca certificate is not a ca")
	}
	caKey, err := parseOpenVpnPrivateKeyPem(caKeyPem)
	if err != nil {
		return nil, fmt.Errorf("openvpn ca key: %w", err)
	}
	if !caKey.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(caCert.PublicKey) {
		return nil, errors.New("openvpn ca key does not match its certificate")
	}
	serverKey, err := ParseOpenVpnTlsCryptV2ServerKeyPem(tlsCryptV2ServerKeyPem)
	if err != nil {
		return nil, err
	}
	return &OpenVpnIssuer{
		caCert:              caCert,
		caCertPem:           pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}),
		caKey:               caKey,
		tlsCryptV2ServerKey: serverKey,
		tls:                 profileTls,
	}, nil
}

// The fingerprints of what profiles depend on: the CA certificate and the
// tls-crypt-v2 server key. A proxy host that holds the same ones gives the
// same fingerprints, so the api places profiles only where they work.
func (self *OpenVpnIssuer) Fingerprints() []string {
	return OpenVpnTrustFingerprints(self.caCert, self.tlsCryptV2ServerKey)
}

func OpenVpnTrustFingerprints(caCert *x509.Certificate, serverKey *OpenVpnTlsCryptV2ServerKey) []string {
	sum := sha256.Sum256(caCert.Raw)
	return []string{fmt.Sprintf("ca:%x", sum[:8]), "tc:" + serverKey.Fingerprint()}
}

// Issues one profile for the server and port, on the transport.
func (self *OpenVpnIssuer) IssueProfile(
	profileId OpenVpnProfileId,
	serverName string,
	port int,
	transport string,
	now time.Time,
) (*OpenVpnIssuedProfile, error) {
	if !ValidOpenVpnTransport(transport) {
		return nil, fmt.Errorf("openvpn transport %q", transport)
	}
	if serverName == "" || strings.ContainsAny(serverName, " \t\r\n") || port <= 0 || 65535 < port {
		return nil, errors.New("openvpn profile server name or port invalid")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(10 * 365 * 24 * time.Hour)
	if self.caCert.NotAfter.Before(notAfter) {
		notAfter = self.caCert.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: newOpenVpnSerial(),
		Subject:      pkix.Name{CommonName: profileId.String()},
		// an hour back for a client whose clock runs behind
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, self.caCert, &key.PublicKey, self.caKey)
	if err != nil {
		return nil, err
	}
	keyDer, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	tlsCryptV2KeyPem, err := self.tlsCryptV2ServerKey.GenerateClientKeyPem(OpenVpnProfileMetadata(profileId))
	if err != nil {
		return nil, err
	}
	profile := &OpenVpnIssuedProfile{
		ProfileId:         profileId,
		CaCertPem:         string(self.caCertPem),
		ClientCertPem:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		ClientKeyPem:      string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDer})),
		TlsCryptV2KeyPem:  string(tlsCryptV2KeyPem),
		CertificateSha256: sha256.Sum256(der),
		NotAfter:          notAfter,
	}
	clear(keyDer)
	profile.Ovpn = OpenVpnProfileText(profile, serverName, port, transport, self.tls)
	return profile, nil
}

// The profile file: the client settings the bridge accepts, and the four
// credentials inline.
func OpenVpnProfileText(profile *OpenVpnIssuedProfile, serverName string, port int, transport string, profileTls OpenVpnProfileTls) string {
	lines := []string{
		"# URnetwork OpenVPN profile " + profile.ProfileId.String(),
		"# The tunnel ends on URnetwork's proxy host and has no sealed session.",
		"client",
		"dev tun",
	}
	if transport == OpenVpnTransportTcp {
		lines = append(lines, "proto tcp-client")
	} else {
		lines = append(lines, "proto udp")
	}
	lines = append(lines,
		fmt.Sprintf("remote %s %d", serverName, port),
		"nobind",
		"resolv-retry infinite",
		"remote-cert-tls server",
		"verify-x509-name "+OpenVpnServerName+" name",
		"tls-version-min 1.3",
	)
	if profileTls.Tls13CipherSuite != "" {
		lines = append(lines, "tls-ciphersuites "+profileTls.Tls13CipherSuite)
	}
	if 0 < len(profileTls.Groups) {
		lines = append(lines, "tls-groups "+strings.Join(profileTls.Groups, ":"))
	}
	lines = append(lines, "data-ciphers "+OpenVpnDataCipher)
	if transport != OpenVpnTransportTcp {
		lines = append(lines, "explicit-exit-notify 1")
	}
	lines = append(lines, "verb 3")
	inline := func(tag string, pemText string) {
		lines = append(lines, "<"+tag+">", strings.TrimRight(pemText, "\n"), "</"+tag+">")
	}
	inline("ca", profile.CaCertPem)
	inline("cert", profile.ClientCertPem)
	inline("key", profile.ClientKeyPem)
	inline("tls-crypt-v2", profile.TlsCryptV2KeyPem)
	return strings.Join(lines, "\n") + "\n"
}

// Makes the CA that issues client certificates and the server certificate:
// ECDSA P-256, for ops to put in the vault once.
func GenerateOpenVpnCa(commonName string, notBefore time.Time, notAfter time.Time) (certPem []byte, keyPem []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          newOpenVpnSerial(),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	return encodeOpenVpnCertificateAndKey(der, key)
}

// Issues the proxy hosts' server certificate, named OpenVpnServerName, with
// the CA.
func IssueOpenVpnServerCertificate(caCertPem []byte, caKeyPem []byte, notBefore time.Time, notAfter time.Time) (certPem []byte, keyPem []byte, err error) {
	caCert, err := parseOpenVpnCertificatePem(caCertPem)
	if err != nil {
		return nil, nil, err
	}
	caKey, err := parseOpenVpnPrivateKeyPem(caKeyPem)
	if err != nil {
		return nil, nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          newOpenVpnSerial(),
		Subject:               pkix.Name{CommonName: OpenVpnServerName},
		DNSNames:              []string{OpenVpnServerName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	return encodeOpenVpnCertificateAndKey(der, key)
}

// What a proxy host serves with: its server certificate, the client CA, and
// the tls-crypt-v2 server keys, from their PEMs. The server certificate must
// be the CA's, ECDSA P-256 and named OpenVpnServerName.
func OpenVpnServerTrust(caCertPem []byte, serverCertPem []byte, serverKeyPem []byte, tlsCryptV2ServerKeyPems ...[]byte) (
	certificate tls.Certificate,
	clientCas *x509.CertPool,
	tlsCryptV2ServerKeys []*OpenVpnTlsCryptV2ServerKey,
	fingerprints []string,
	err error,
) {
	caCert, err := parseOpenVpnCertificatePem(caCertPem)
	if err != nil {
		return
	}
	certificate, err = tls.X509KeyPair(serverCertPem, serverKeyPem)
	if err != nil {
		return
	}
	serverCert, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return
	}
	if serverCert.Subject.CommonName != OpenVpnServerName {
		err = fmt.Errorf("openvpn server certificate is named %q, not %q", serverCert.Subject.CommonName, OpenVpnServerName)
		return
	}
	if publicKey, ok := serverCert.PublicKey.(*ecdsa.PublicKey); !ok || publicKey.Curve != elliptic.P256() {
		err = errors.New("openvpn server certificate is not ECDSA P-256")
		return
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err = serverCert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		err = fmt.Errorf("openvpn server certificate is not the ca's: %w", err)
		return
	}
	if len(tlsCryptV2ServerKeyPems) == 0 {
		err = errors.New("no openvpn tls-crypt-v2 server key")
		return
	}
	for _, keyPem := range tlsCryptV2ServerKeyPems {
		var serverKey *OpenVpnTlsCryptV2ServerKey
		serverKey, err = ParseOpenVpnTlsCryptV2ServerKeyPem(keyPem)
		if err != nil {
			return
		}
		tlsCryptV2ServerKeys = append(tlsCryptV2ServerKeys, serverKey)
	}
	clientCas = roots
	fingerprints = OpenVpnTrustFingerprints(caCert, tlsCryptV2ServerKeys[0])
	return
}

func newOpenVpnSerial() *big.Int {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return serial
}

func encodeOpenVpnCertificateAndKey(der []byte, key *ecdsa.PrivateKey) (certPem []byte, keyPem []byte, err error) {
	keyDer, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keyDer)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDer}),
		nil
}

func parseOpenVpnCertificatePem(certPem []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPem)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseOpenVpnPrivateKeyPem(keyPem []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(keyPem)
	if block == nil {
		return nil, errors.New("not a PEM key")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("PEM %q is not a private key", block.Type)
	}
	if err != nil {
		return nil, err
	}
	signer, ok := key.(*ecdsa.PrivateKey)
	if !ok || signer.Curve != elliptic.P256() {
		return nil, errors.New("key is not ECDSA P-256")
	}
	return signer, nil
}

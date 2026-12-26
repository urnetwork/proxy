package proxy

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect/v2026"
)

// An issuer for the profile tls settings, or its error.
func newOvpnTestIssuer(t testing.TB, profileTls OpenVpnProfileTls) (*OpenVpnIssuer, error) {
	t.Helper()
	now := time.Now()
	caCertPem, caKeyPem, err := GenerateOpenVpnCa("URnetwork OpenVPN test CA", now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := GenerateOpenVpnTlsCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	return NewOpenVpnIssuer(caCertPem, caKeyPem, serverKey.Pem(), profileTls)
}

// The profile file the issuer writes, over udp.
func ovpnTestProfileText(t testing.TB, issuer *OpenVpnIssuer) string {
	t.Helper()
	var profileId OpenVpnProfileId
	copy(profileId[:], connect.NewId().Bytes())
	profile, err := issuer.IssueProfile(profileId, "edge.example.com", 7134, OpenVpnTransportUdp, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return profile.Ovpn
}

// The lines of the file that start with the option.
func ovpnTestOptionLines(ovpn string, option string) []string {
	var lines []string
	for _, line := range strings.Split(ovpn, "\n") {
		if line == option || strings.HasPrefix(line, option+" ") {
			lines = append(lines, line)
		}
	}
	return lines
}

// A tls-groups line with a group the client's OpenSSL lacks stops openvpn at
// startup: openvpn 2.6.19 on OpenSSL 3.0.13 exits with "Failed to set allowed
// TLS group list" on the old example, X25519MLKEM768:X25519. The issuer
// refuses it, and every other name or list openvpn on OpenSSL 1.1.1 or 3.0
// cannot take, with the group and why.
func TestOpenVpnIssuerRefusesGroupsOpenSslLacks(t *testing.T) {
	for _, c := range []struct {
		groups []string
		want   []string
	}{
		// the old example
		{groups: []string{"X25519MLKEM768", "X25519"}, want: []string{`"X25519MLKEM768"`, "needs OpenSSL 3.5+", "leave Groups empty"}},
		{groups: []string{"X25519MLKEM768"}, want: []string{`"X25519MLKEM768"`, "needs OpenSSL 3.5+"}},
		{groups: []string{"X25519", "SecP256r1MLKEM768"}, want: []string{`"SecP256r1MLKEM768"`, "needs OpenSSL 3.5+"}},
		{groups: []string{"SecP384r1MLKEM1024"}, want: []string{`"SecP384r1MLKEM1024"`, "needs OpenSSL 3.5+"}},
		{groups: []string{"MLKEM768"}, want: []string{`"MLKEM768"`, "needs OpenSSL 3.5+"}},
		// OpenSSL 3.0's names, which openvpn on 1.1.1 does not take
		{groups: []string{"P-256"}, want: []string{`"P-256"`, "OpenSSL 1.1.1", "write secp256r1"}},
		{groups: []string{"X25519", "P-384"}, want: []string{`"P-384"`, "write secp384r1"}},
		{groups: []string{"P-521"}, want: []string{`"P-521"`, "write secp521r1"}},
		{groups: []string{"x25519"}, want: []string{`"x25519"`, "write X25519"}},
		{groups: []string{"x448"}, want: []string{`"x448"`, "write X448"}},
		{groups: []string{"ffdhe2048"}, want: []string{`"ffdhe2048"`, "finite-field"}},
		{groups: []string{"ffdhe8192"}, want: []string{`"ffdhe8192"`, "finite-field"}},
		// not a TLS 1.3 group by a name openvpn takes everywhere
		{groups: []string{"X25519", "bogus"}, want: []string{`"bogus"`, "not a TLS 1.3 group"}},
		{groups: []string{"secp256k1"}, want: []string{`"secp256k1"`, "not a TLS 1.3 group"}},
		{groups: []string{"brainpoolP256r1"}, want: []string{`"brainpoolP256r1"`, "not a TLS 1.3 group"}},
		{groups: []string{""}, want: []string{`""`, "not a TLS 1.3 group"}},
		{groups: []string{"X25519:secp384r1"}, want: []string{`"X25519:secp384r1"`, "not a TLS 1.3 group"}},
		{groups: []string{"X25519\nremote evil.example 1"}, want: []string{"not a TLS 1.3 group"}},
		// a group named twice, by one name or two
		{groups: []string{"X25519", "X25519"}, want: []string{`"X25519"`, "named twice"}},
		{groups: []string{"secp256r1", "prime256v1"}, want: []string{`"prime256v1"`, "P-256", `"secp256r1"`, "named twice"}},
	} {
		issuer, err := newOvpnTestIssuer(t, OpenVpnProfileTls{Groups: c.groups})
		if err == nil {
			t.Errorf("groups %q: the issuer took them and writes %q", c.groups, ovpnTestOptionLines(ovpnTestProfileText(t, issuer), "tls-groups"))
			continue
		}
		if issuer != nil {
			t.Errorf("groups %q: an issuer with the error %v", c.groups, err)
		}
		for _, want := range c.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("groups %q: the error %q lacks %q", c.groups, err, want)
			}
		}
	}
}

// The groups openvpn takes on OpenSSL 1.1.1 and 3.0, X25519 among them, are
// written as one tls-groups line, in their order, joined by colons; no
// groups, no line.
func TestOpenVpnIssuerWritesPortableGroups(t *testing.T) {
	for _, c := range []struct {
		groups []string
		want   []string
	}{
		{groups: nil, want: nil},
		{groups: []string{}, want: nil},
		{groups: []string{"X25519"}, want: []string{"tls-groups X25519"}},
		{groups: []string{"X25519", "X448"}, want: []string{"tls-groups X25519:X448"}},
		{groups: []string{"secp256r1", "X25519"}, want: []string{"tls-groups secp256r1:X25519"}},
		{groups: []string{"X25519", "prime256v1"}, want: []string{"tls-groups X25519:prime256v1"}},
		{groups: []string{"X25519", "secp384r1"}, want: []string{"tls-groups X25519:secp384r1"}},
		{groups: []string{"X25519", "secp521r1"}, want: []string{"tls-groups X25519:secp521r1"}},
		{groups: []string{"secp521r1", "X448", "prime256v1", "X25519", "secp384r1"}, want: []string{"tls-groups secp521r1:X448:prime256v1:X25519:secp384r1"}},
	} {
		issuer, err := newOvpnTestIssuer(t, OpenVpnProfileTls{Groups: c.groups})
		if err != nil {
			t.Errorf("groups %q: %v", c.groups, err)
			continue
		}
		ovpn := ovpnTestProfileText(t, issuer)
		got := ovpnTestOptionLines(ovpn, "tls-groups")
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("groups %q: the profile's tls-groups lines are %q, want %q", c.groups, got, c.want)
		}
		// after the version floor, before the data channel
		if 0 < len(c.want) && !strings.Contains(ovpn, "tls-version-min 1.3\n"+c.want[0]+"\ndata-ciphers "+OpenVpnDataCipher+"\n") {
			t.Errorf("groups %q: the tls-groups line is out of place:\n%s", c.groups, ovpn)
		}
	}
}

// The bridge's TLS offers X25519MLKEM768 and X25519, and a named list keeps
// a client to its groups, so a list without X25519 makes a profile no client
// can connect with: a client kept to secp384r1 gets a handshake failure from
// the bridge. The issuer refuses such a list and says what is missing.
func TestOpenVpnIssuerRefusesGroupsWithoutX25519(t *testing.T) {
	for _, groups := range [][]string{
		{"secp384r1"},
		{"X448"},
		{"secp256r1"},
		{"prime256v1"},
		{"secp521r1"},
		{"secp256r1", "secp521r1"},
		{"prime256v1", "X448", "secp384r1"},
	} {
		issuer, err := newOvpnTestIssuer(t, OpenVpnProfileTls{Groups: groups})
		if err == nil {
			t.Errorf("groups %q: the issuer took them and writes %q", groups, ovpnTestOptionLines(ovpnTestProfileText(t, issuer), "tls-groups"))
			continue
		}
		if issuer != nil {
			t.Errorf("groups %q: an issuer with the error %v", groups, err)
		}
		for _, want := range []string{fmt.Sprintf("%q", strings.Join(groups, ":")), "lack X25519", "X25519MLKEM768 and X25519"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("groups %q: the error %q lacks %q", groups, err, want)
			}
		}
	}
}

// The issuer writes the groups it checked, whatever the caller's slice
// becomes after.
func TestOpenVpnIssuerKeepsCheckedGroups(t *testing.T) {
	groups := []string{"X25519", "secp384r1"}
	issuer, err := newOvpnTestIssuer(t, OpenVpnProfileTls{Groups: groups})
	if err != nil {
		t.Fatal(err)
	}
	groups[0] = "X25519MLKEM768"
	if got := ovpnTestOptionLines(ovpnTestProfileText(t, issuer), "tls-groups"); len(got) != 1 || got[0] != "tls-groups X25519:secp384r1" {
		t.Fatalf("the profile's tls-groups lines are %q", got)
	}
}

// A tls-ciphersuites line without a suite the client's OpenSSL knows stops
// openvpn at startup: openvpn 2.6.19 on OpenSSL 3.0.13 exits with "Failed to
// set restricted TLS 1.3 cipher list" on BOGUS or a lower case name, and a
// CCM suite, which Go's TLS lacks, fails the bridge's handshake. The issuer
// refuses each, and the line injection an unchecked suite allowed.
func TestOpenVpnIssuerRefusesSuitesOpenSslOrBridgeLacks(t *testing.T) {
	for _, suite := range []string{
		"BOGUS",
		"tls_aes_256_gcm_sha384",
		// openvpn turns this spelling into TLS_AES_256_GCM_SHA384; the issuer
		// writes only the name every TLS stack has
		"TLS-AES-256-GCM-SHA384",
		"TLS_AES_128_CCM_SHA256",
		"TLS_AES_128_CCM_8_SHA256",
		"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_AES_256_GCM_SHA384\nremote evil.example 1",
	} {
		issuer, err := newOvpnTestIssuer(t, OpenVpnProfileTls{Tls13CipherSuite: suite})
		if err == nil {
			t.Errorf("suite %q: the issuer took it and writes %q", suite, ovpnTestOptionLines(ovpnTestProfileText(t, issuer), "tls-ciphersuites"))
			continue
		}
		if issuer != nil {
			t.Errorf("suite %q: an issuer with the error %v", suite, err)
		}
		if !strings.Contains(err.Error(), fmt.Sprintf("%q", suite)) || !strings.Contains(err.Error(), "TLS_AES_256_GCM_SHA384") {
			t.Errorf("suite %q: the error %q does not name it and the suites taken", suite, err)
		}
	}
}

// The TLS 1.3 suites every side has are written as one tls-ciphersuites
// line; no suite, no line.
func TestOpenVpnIssuerWritesPortableSuites(t *testing.T) {
	for _, c := range []struct {
		suite string
		want  []string
	}{
		{suite: "", want: nil},
		{suite: "TLS_AES_128_GCM_SHA256", want: []string{"tls-ciphersuites TLS_AES_128_GCM_SHA256"}},
		{suite: "TLS_AES_256_GCM_SHA384", want: []string{"tls-ciphersuites TLS_AES_256_GCM_SHA384"}},
		{suite: "TLS_CHACHA20_POLY1305_SHA256", want: []string{"tls-ciphersuites TLS_CHACHA20_POLY1305_SHA256"}},
	} {
		issuer, err := newOvpnTestIssuer(t, OpenVpnProfileTls{Tls13CipherSuite: c.suite})
		if err != nil {
			t.Errorf("suite %q: %v", c.suite, err)
			continue
		}
		if got := ovpnTestOptionLines(ovpnTestProfileText(t, issuer), "tls-ciphersuites"); strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("suite %q: the profile's tls-ciphersuites lines are %q, want %q", c.suite, got, c.want)
		}
	}
}

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A forwarded request (one that is no CONNECT) ends by itself. It used to be
// retried for as long as its client stayed connected, whatever the failure: a
// request the transport refuses before it dials, such as one whose scheme it
// does not speak, was never answered and held its connection for hours.

const forwardEndTestWait = 10 * time.Second

func forwardEndTestSettings() *HttpProxySettings {
	settings := testHttpSettings()
	settings.ProxyConnectTimeout = 20 * time.Millisecond
	settings.ProxyConnectBudget = 1500 * time.Millisecond
	settings.ProxyIdleTimeout = 500 * time.Millisecond
	return settings
}

// Sends one request and keeps the connection open, as the clients did.
func forwardEndTestRequest(t *testing.T, proxyAddr string, requestLine string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "%s HTTP/1.1\r\nHost: destination.test\r\n\r\n", requestLine)
	conn.SetReadDeadline(time.Now().Add(forwardEndTestWait))
	return conn, bufio.NewReader(conn)
}

func forwardEndTestIdle(t *testing.T, proxy *HttpProxy) {
	t.Helper()
	deadline := time.Now().Add(forwardEndTestWait)
	for 0 < proxy.ActiveCount() {
		if !time.Now().Before(deadline) {
			t.Fatalf("%d requests still run", proxy.ActiveCount())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The outcomes the proxy reports.
type forwardEndOutcomes struct {
	stateLock sync.Mutex
	ends      []DialEnd
}

func forwardEndTestOutcomes(proxy *HttpProxy) *forwardEndOutcomes {
	self := &forwardEndOutcomes{}
	proxy.ReportDialOutcome = func(r *http.Request, outcome DialOutcome) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.ends = append(self.ends, outcome.End)
	}
	return self
}

// The request reported this one outcome.
func (self *forwardEndOutcomes) require(t *testing.T, end DialEnd) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.ends) != 1 || self.ends[0] != end {
		t.Errorf("reported %v, want one %v", self.ends, end)
	}
}

// A request no retry can change is answered at once and dials nothing.
func TestForwardedRequestThatCannotBeSentIsAnswered(t *testing.T) {
	for _, requestLine := range []string{
		"GET ws://destination.test/",
		"GET ftp://destination.test/",
		"GET /origin-form",
		"HEAD ws://destination.test/",
		"POST ws://destination.test/",
	} {
		t.Run(requestLine, func(t *testing.T) {
			var dials atomic.Int64
			proxy := NewHttpProxy(forwardEndTestSettings())
			proxy.ConnectDialContextWithRequest = func(ctx context.Context, r *http.Request, network string, addr string) (net.Conn, error) {
				dials.Add(1)
				return nil, errors.New("not dialed")
			}
			outcomes := forwardEndTestOutcomes(proxy)
			proxyAddr, stop := startHttpProxy(t, proxy)
			defer stop()
			start := time.Now()
			_, reader := forwardEndTestRequest(t, proxyAddr, requestLine)
			response, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatalf("not answered within %s: %v", time.Since(start), err)
			}
			if response.StatusCode < 400 || http.StatusInternalServerError == response.StatusCode {
				t.Errorf("answered %d", response.StatusCode)
			}
			if time.Second < time.Since(start) {
				t.Errorf("answered after %s", time.Since(start))
			}
			if n := dials.Load(); n != 0 {
				t.Errorf("dialed %d times", n)
			}
			forwardEndTestIdle(t, proxy)
			outcomes.require(t, DialEndFailed)
			if n := proxy.Stats().RequestsUnsendable; n != 1 {
				t.Errorf("counted %d unsendable requests", n)
			}
		})
	}
}

// A request whose every dial fails is answered within the connect budget, as a
// CONNECT is, and not retried for as long as its client waits.
func TestForwardedRequestIsBoundedByTheConnectBudget(t *testing.T) {
	var dials atomic.Int64
	settings := forwardEndTestSettings()
	proxy := NewHttpProxy(settings)
	proxy.ConnectDialContextWithRequest = func(ctx context.Context, r *http.Request, network string, addr string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("no way there now")
	}
	outcomes := forwardEndTestOutcomes(proxy)
	proxyAddr, stop := startHttpProxy(t, proxy)
	defer stop()
	start := time.Now()
	_, reader := forwardEndTestRequest(t, proxyAddr, "GET http://destination.test/")
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("not answered within %s: %v", time.Since(start), err)
	}
	if response.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("answered %d", response.StatusCode)
	}
	if elapsed := time.Since(start); elapsed < settings.ProxyConnectBudget/2 || 3*settings.ProxyConnectBudget < elapsed {
		t.Errorf("answered after %s, budget %s", elapsed, settings.ProxyConnectBudget)
	}
	if dials.Load() < 2 {
		t.Error("a dial failure was not retried within the budget")
	}
	forwardEndTestIdle(t, proxy)
	outcomes.require(t, DialEndTimeout)
	if n := proxy.Stats().RequestTimeouts; n != 1 {
		t.Errorf("counted %d request timeouts", n)
	}
}

// A client that is refused and then neither reads nor closes: a CONNECT's
// connection is closed at once, and a forwarded request's after the idle
// timeout, so neither holds the connection.
func TestRefusedClientThatStaysIsClosed(t *testing.T) {
	for _, requestLine := range []string{"CONNECT destination.test:443", "GET http://destination.test/", "POST http://destination.test/"} {
		for _, class := range []ConnectRefusalClass{ConnectRefusalForbidden, ConnectRefusalUnknownProxy, ConnectRefusalUnauthenticated} {
			t.Run(fmt.Sprintf("%s class %d", requestLine, class), func(t *testing.T) {
				settings := forwardEndTestSettings()
				proxy := NewHttpProxy(settings)
				proxy.ConnectDialContextWithRequest = func(ctx context.Context, r *http.Request, network string, addr string) (net.Conn, error) {
					return nil, NewConnectRefusal(class, errors.New("not in the plan"))
				}
				proxyAddr, stop := startHttpProxy(t, proxy)
				defer stop()
				start := time.Now()
				_, reader := forwardEndTestRequest(t, proxyAddr, requestLine)
				forwardEndTestIdle(t, proxy)
				// the end of the stream is the proxy's close
				answer, err := io.ReadAll(reader)
				if err != nil {
					t.Fatalf("the refused connection was still open after %s: %v", time.Since(start), err)
				}
				t.Logf("closed after %s, answer of %d bytes", time.Since(start).Round(10*time.Millisecond), len(answer))
				if len(answer) == 0 {
					t.Error("no answer")
				}
			})
		}
	}
}

// A destination that takes every request and closes without an answer: the
// request may be sent again, and only within the connect budget.
func TestForwardedRequestNeverAnsweredIsBounded(t *testing.T) {
	backend := listenTCP(t, func(conn net.Conn) {
		buf := make([]byte, 4096)
		conn.Read(buf)
		conn.Close()
	})
	settings := forwardEndTestSettings()
	proxy := NewHttpProxy(settings)
	proxy.ConnectDialContextWithRequest = func(ctx context.Context, r *http.Request, network string, addr string) (net.Conn, error) {
		return net.Dial("tcp", backend)
	}
	outcomes := forwardEndTestOutcomes(proxy)
	proxyAddr, stop := startHttpProxy(t, proxy)
	defer stop()
	start := time.Now()
	_, reader := forwardEndTestRequest(t, proxyAddr, "GET http://destination.test/")
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("not answered within %s: %v", time.Since(start), err)
	}
	if response.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("answered %d", response.StatusCode)
	}
	if elapsed := time.Since(start); 3*settings.ProxyConnectBudget < elapsed {
		t.Errorf("answered after %s, budget %s", elapsed, settings.ProxyConnectBudget)
	}
	forwardEndTestIdle(t, proxy)
	// its dial phase ended dialed, whatever the destination did
	outcomes.require(t, DialEndDialed)
}

// A SOCKS client whose sign-in is refused, and which then neither reads nor
// closes, is told so and closed at once.
func TestRefusedSocksClientThatStaysIsClosed(t *testing.T) {
	proxy := NewSocksProxy(testSocksSettings())
	proxy.ValidUser = func(user string, password string, userAddr string) bool { return false }
	proxyAddr := freeTCPAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		proxy.ListenAndServe(ctx, "tcp", proxyAddr)
	}()
	defer func() {
		cancel()
		<-done
	}()
	waitForTCP(t, proxyAddr)

	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(forwardEndTestWait))
	start := time.Now()
	// a greeting that offers a sign-in, and the sign-in
	if _, err := conn.Write([]byte{5, 1, 2, 1, 1, 'u', 1, 'p'}); err != nil {
		t.Fatal(err)
	}
	answer, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("the refused connection was still open after %s: %v", time.Since(start), err)
	}
	if want := []byte{5, 2, 1, 1}; !bytes.Equal(answer, want) {
		t.Errorf("answered %v, want %v", answer, want)
	}
	if time.Second < time.Since(start) {
		t.Errorf("closed after %s", time.Since(start))
	}
}

package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect/v2026"
)

// The outcomes one proxy reported, in order. Safe for concurrent use.
type dialOutcomeRecorder struct {
	stateLock sync.Mutex
	outcomes  []DialOutcome
	networks  []string
}

func (self *dialOutcomeRecorder) record(network string, outcome DialOutcome) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.outcomes = append(self.outcomes, outcome)
	self.networks = append(self.networks, network)
}

func (self *dialOutcomeRecorder) ends() []DialEnd {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ends := []DialEnd{}
	for _, outcome := range self.outcomes {
		ends = append(ends, outcome.End)
	}
	return ends
}

func (self *dialOutcomeRecorder) last() DialOutcome {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.outcomes[len(self.outcomes)-1]
}

// Reads the proxy's answer to one CONNECT on its client end.
func readConnectStatus(t *testing.T, peer net.Conn) int {
	t.Helper()
	response, err := http.ReadResponse(bufio.NewReader(peer), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("the CONNECT was not answered: %v", err)
	}
	response.Body.Close()
	return response.StatusCode
}

// Each CONNECT reports one outcome when its dial phase ends, however many
// attempts its budget held: a refusal, the budget's end after retries, the
// client's departure, and a dial, each with the last attempt's error.
func TestHttpConnectReportsOneDialOutcome(t *testing.T) {
	connect.MessagePoolCounts()
	synctest.Test(t, func(t *testing.T) {
		settings := testHttpSettings()
		settings.ProxyConnectBudget = 30 * time.Second
		recorder := &dialOutcomeRecorder{}
		refusal := NewConnectRefusal(ConnectRefusalForbidden, errors.New("refused"))
		transient := errors.New("transient dial failure")
		dialing := make(chan struct{}, 1)
		// what the next CONNECT's dials do (a CONNECT test request carries
		// no usable target, so the test names it)
		var mode atomic.Value
		proxy := NewHttpProxy(settings)
		proxy.ReportDialOutcome = func(r *http.Request, outcome DialOutcome) {
			recorder.record("tcp", outcome)
		}
		proxy.ConnectDialContextWithRequest = func(ctx context.Context, r *http.Request, network string, addr string) (net.Conn, error) {
			switch mode.Load() {
			case "refused":
				return nil, refusal
			case "transient":
				return nil, transient
			case "leave":
				select {
				case dialing <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return nil, ctx.Err()
			default:
				client, upstream := net.Pipe()
				go func() {
					io.Copy(io.Discard, upstream)
					upstream.Close()
				}()
				return client, nil
			}
		}

		mode.Store("refused")
		peer, handlerDone := serveConnectInBubble(proxy, "refused.test:443")
		if status := readConnectStatus(t, peer); status != http.StatusForbidden {
			t.Fatalf("refused: status %d", status)
		}
		peer.Close()
		<-handlerDone
		if ends := recorder.ends(); len(ends) != 1 || ends[0] != DialEndRefused || !errors.Is(recorder.last().Err, refusal) {
			t.Fatalf("refused: outcomes %v (last %+v), want one refused with its refusal", ends, recorder.last())
		}

		// six attempts in the budget, one outcome
		mode.Store("transient")
		peer, handlerDone = serveConnectInBubble(proxy, "transient.test:443")
		if status := readConnectStatus(t, peer); status != http.StatusGatewayTimeout {
			t.Fatalf("transient: status %d", status)
		}
		peer.Close()
		<-handlerDone
		if ends := recorder.ends(); len(ends) != 2 || ends[1] != DialEndTimeout || !errors.Is(recorder.last().Err, transient) {
			t.Fatalf("transient: outcomes %v (last %+v), want one timeout with the last attempt's error", ends, recorder.last())
		}
		if stats := proxy.Stats(); stats.ConnectDialErrors != 7 || stats.ConnectTimeouts != 1 {
			t.Fatalf("transient: stats %+v, want each of the six attempts counted and one timeout", stats)
		}

		mode.Store("leave")
		peer, handlerDone = serveConnectInBubble(proxy, "leave.test:443")
		<-dialing
		peer.Close()
		<-handlerDone
		if ends := recorder.ends(); len(ends) != 3 || ends[2] != DialEndClientGone || !errors.Is(recorder.last().Err, context.Canceled) {
			t.Fatalf("leave: outcomes %v (last %+v), want one client_gone", ends, recorder.last())
		}

		mode.Store("dialed")
		peer, handlerDone = serveConnectInBubble(proxy, "dialed.test:443")
		if status := readConnectStatus(t, peer); status != http.StatusOK {
			t.Fatalf("dialed: status %d", status)
		}
		peer.Close()
		<-handlerDone
		if ends := recorder.ends(); len(ends) != 4 || ends[3] != DialEndDialed || recorder.last().Err != nil {
			t.Fatalf("dialed: outcomes %v (last %+v), want one dialed", ends, recorder.last())
		}
	})
}

// A forwarded request reports one outcome too: dialed once a response came,
// refused at a refusal, with the dial's own error.
func TestHttpForwardReportsOneDialOutcome(t *testing.T) {
	origin := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go origin.Serve(listener)
	defer origin.Close()

	recorder := &dialOutcomeRecorder{}
	refusal := NewConnectRefusal(ConnectRefusalForbidden, errors.New("refused"))
	proxy := NewHttpProxy(testHttpSettings())
	proxy.ReportDialOutcome = func(r *http.Request, outcome DialOutcome) {
		recorder.record("tcp", outcome)
	}
	proxy.ConnectDialContextWithRequest = func(ctx context.Context, r *http.Request, network string, addr string) (net.Conn, error) {
		if r.URL.Host == "refused.test" {
			return nil, refusal
		}
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}
	proxyAddr, stop := startHttpProxy(t, proxy)
	defer stop()
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr})}}

	response, err := client.Get("http://origin.test/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	response, err = client.Get("http://refused.test/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("refused: status %d", response.StatusCode)
	}
	ends := recorder.ends()
	if len(ends) != 2 || ends[0] != DialEndDialed || ends[1] != DialEndRefused || !errors.Is(recorder.last().Err, refusal) {
		t.Fatalf("outcomes %v (last %+v), want dialed then refused with its refusal", ends, recorder.last())
	}
}

// A SOCKS CONNECT reports one outcome: dialed, failed with the dial's error,
// or client_gone when the client left while it dialed; the departure is
// counted. A UDP flow of an association reports its own.
func TestSocksConnectReportsOneDialOutcome(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recorder := &dialOutcomeRecorder{}
		failure := errors.New("no route")
		dialing := make(chan struct{}, 1)
		s := &socksServer{
			settings:  testSettings(),
			ValidUser: allowAll,
			ReportDialOutcome: func(req *Request, network string, outcome DialOutcome) {
				recorder.record(network, outcome)
			},
			Dial: func(ctx context.Context, req *Request, network, addr string) (net.Conn, error) {
				switch req.DestAddr.Port {
				case 1:
					return nil, failure
				case 2:
					dialing <- struct{}{}
					<-ctx.Done()
					return nil, ctx.Err()
				default:
					client, upstream := net.Pipe()
					go func() {
						io.Copy(io.Discard, upstream)
						upstream.Close()
					}()
					return client, nil
				}
			},
		}
		serverCtx, cancelServer := context.WithCancel(context.Background())
		defer cancelServer()

		client, served := serveSocksInBubble(serverCtx, s)
		tc := &testClient{t: t, conn: client}
		tc.negotiateUserPass("u", "p")
		if rep, _ := tc.request(cmdConnect, &AddrSpec{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 1}); rep == repSuccess {
			t.Fatal("a failed dial was answered success")
		}
		client.Close()
		<-served

		client, served = serveSocksInBubble(serverCtx, s)
		tc = &testClient{t: t, conn: client}
		tc.negotiateUserPass("u", "p")
		tc.sendConnect(&AddrSpec{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 2})
		<-dialing
		client.Close()
		<-served

		client, served = serveSocksInBubble(serverCtx, s)
		tc = &testClient{t: t, conn: client}
		tc.negotiateUserPass("u", "p")
		if rep, _ := tc.request(cmdConnect, &AddrSpec{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 3}); rep != repSuccess {
			t.Fatalf("a dial was answered %#x", rep)
		}
		client.Close()
		<-served

		want := []DialEnd{DialEndFailed, DialEndClientGone, DialEndDialed}
		if ends := recorder.ends(); len(ends) != len(want) || ends[0] != want[0] || ends[1] != want[1] || ends[2] != want[2] {
			t.Fatalf("outcomes %v, want %v", ends, want)
		}
		if !errors.Is(recorder.outcomes[0].Err, failure) {
			t.Fatalf("the failed dial reported %v, want its error", recorder.outcomes[0].Err)
		}
		if stats := s.Stats().Snapshot(); stats.ConnectClientsGone != 1 || stats.ConnectDialErrors != 2 {
			t.Fatalf("stats %+v, want one client gone and two dial errors", stats)
		}
	})
}

// What the client sends before its CONNECT is answered reaches the target
// first, in order: the bytes the request's reader had buffered, then those the
// watch read during the dial.
func TestSocksConnectKeepsBytesSentBeforeTheReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		targets := make(chan net.Conn, 1)
		s := &socksServer{
			settings:  testSettings(),
			ValidUser: allowAll,
			Dial: func(ctx context.Context, req *Request, network, addr string) (net.Conn, error) {
				<-release
				client, upstream := net.Pipe()
				targets <- upstream
				return client, nil
			},
		}
		serverCtx, cancelServer := context.WithCancel(context.Background())
		defer cancelServer()
		client, served := serveSocksInBubble(serverCtx, s)
		tc := &testClient{t: t, conn: client}
		tc.negotiateUserPass("u", "p")
		// the request and the first bytes in one write, as a pipelining client sends them
		request := []byte{socksVersion, cmdConnect, 0x00}
		request = appendAddrSpec(request, &AddrSpec{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 443})
		tc.mustWrite(append(request, []byte("buffered ")...))
		// more while the dial runs
		tc.mustWrite([]byte("during"))
		close(release)
		target := <-targets
		header := tc.mustRead(3)
		if header[1] != repSuccess {
			t.Fatalf("reply %#x", header[1])
		}
		if _, err := readAddrSpec(client); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len("buffered during"))
		if _, err := io.ReadFull(target, got); err != nil {
			t.Fatal(err)
		}
		if string(got) != "buffered during" {
			t.Fatalf("the target read %q, want %q", got, "buffered during")
		}
		client.Close()
		target.Close()
		<-served
	})
}

// A dial longer than the handshake timeout still gets its tunnel: the
// handshake's read deadline ends with the request, so its expiry during the
// dial does not read as the client leaving.
func TestSocksConnectDialOutlivesTheHandshakeTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settings := testSettings()
		settings.HandshakeTimeout = time.Second
		s := &socksServer{
			settings:  settings,
			ValidUser: allowAll,
			Dial: func(ctx context.Context, req *Request, network, addr string) (net.Conn, error) {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(5 * time.Second):
				}
				client, upstream := net.Pipe()
				go func() {
					io.Copy(io.Discard, upstream)
					upstream.Close()
				}()
				return client, nil
			},
		}
		serverCtx, cancelServer := context.WithCancel(context.Background())
		defer cancelServer()
		client, served := serveSocksInBubble(serverCtx, s)
		tc := &testClient{t: t, conn: client}
		tc.negotiateUserPass("u", "p")
		if rep, _ := tc.request(cmdConnect, &AddrSpec{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 443}); rep != repSuccess {
			t.Fatalf("a dial longer than the handshake timeout was answered %#x", rep)
		}
		if stats := s.Stats().Snapshot(); stats.ConnectClientsGone != 0 {
			t.Fatalf("stats %+v: the handshake deadline read as the client leaving", stats)
		}
		client.Close()
		<-served
	})
}

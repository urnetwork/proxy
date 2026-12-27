// A CONNECT whose dial panics: the attempt failed, and the client is answered.
package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect/v2026"
)

// Settings with a budget of three attempts, on a bubble's clock: at 0, 1 and
// 3 seconds.
func connectPanicSettings() *HttpProxySettings {
	settings := testHttpSettings()
	settings.ProxyConnectTimeout = minProxyConnectTimeout
	settings.ProxyConnectBudget = 3500 * time.Millisecond
	return settings
}

// The client of a CONNECT whose dials all panic is answered 504 at the
// budget, as after any failed dial. The panic used to unwind past the taken
// over connection, which closed with no status.
func TestConnectDialPanicIsAnswered(t *testing.T) {
	connect.MessagePoolCounts()
	synctest.Test(t, func(t *testing.T) {
		settings := connectPanicSettings()
		start := time.Now()
		var dials atomic.Int64
		outcomes := make(chan DialOutcome, 8)
		proxy := NewHttpProxy(settings)
		proxy.ConnectDialContextWithRequest = func(context.Context, *http.Request, string, string) (net.Conn, error) {
			dials.Add(1)
			panic("synthetic dial panic")
		}
		proxy.ReportDialOutcome = func(r *http.Request, outcome DialOutcome) {
			outcomes <- outcome
		}
		peer, handlerDone := serveConnectInBubble(proxy, "panic.test:443")
		defer func() {
			peer.Close()
			<-handlerDone
		}()

		peer.SetReadDeadline(start.Add(time.Minute))
		response, err := http.ReadResponse(bufio.NewReader(peer), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("the connection ended with no answer: %v", err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusGatewayTimeout || time.Since(start) != settings.ProxyConnectBudget {
			t.Fatalf("status %d after %s, want 504 after %s", response.StatusCode, time.Since(start), settings.ProxyConnectBudget)
		}
		if got := dials.Load(); got != 3 {
			t.Fatalf("%d dials, want 3", got)
		}
		if got := proxy.Stats().ConnectDialErrors; got != 3 {
			t.Fatalf("%d dial errors counted, want 3", got)
		}
		synctest.Wait()
		if len(outcomes) != 1 {
			t.Fatalf("%d outcomes reported, want 1", len(outcomes))
		}
		if outcome := <-outcomes; outcome.End != DialEndTimeout {
			t.Fatalf("outcome %v, want the budget's timeout", outcome.End)
		}
	})
}

// A panic that passes costs one backoff: the next attempt's tunnel carries
// the client's bytes.
func TestConnectDialPanicThatPassesIsRetried(t *testing.T) {
	connect.MessagePoolCounts()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var dials atomic.Int64
		origin, upstream := net.Pipe()
		defer origin.Close()
		proxy := NewHttpProxy(connectPanicSettings())
		proxy.ConnectDialContextWithRequest = func(context.Context, *http.Request, string, string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				panic("synthetic dial panic")
			}
			return upstream, nil
		}
		peer, handlerDone := serveConnectInBubble(proxy, "panic-once.test:443")
		defer func() {
			peer.Close()
			<-handlerDone
		}()

		peer.SetDeadline(start.Add(time.Minute))
		origin.SetDeadline(start.Add(time.Minute))
		response, err := http.ReadResponse(bufio.NewReader(peer), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("the connection ended with no answer: %v", err)
		}
		if response.StatusCode != http.StatusOK || time.Since(start) != minProxyConnectTimeout {
			t.Fatalf("status %d after %s, want 200 after one %s backoff", response.StatusCode, time.Since(start), minProxyConnectTimeout)
		}
		if _, err := peer.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 5)
		if _, err := io.ReadFull(origin, got); err != nil || string(got) != "hello" {
			t.Fatalf("the origin read %q, %v", got, err)
		}
	})
}

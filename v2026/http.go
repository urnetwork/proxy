package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect/v2026"
)

// a simple http/https proxy focused on proper file descriptor management

// discardLog swallows net/http's per-connection error logging. Connections and
// packet flow driven by a client must never log on the server: the client picks
// the rate, and the server pays. See `SocksStats` for the same reasoning on the
// socks path.
var discardLog = log.New(io.Discard, "", 0)

// minProxyConnectTimeout floors the dial backoff.
// `connect.NewPacedReconnect(0)` yields an already-closed channel, so a zero
// ProxyConnectTimeout (the struct's zero value, and `NewHttpProxy`'s default)
// would turn the dial retry into a hot spin that pegs a core.
const minProxyConnectTimeout = 1 * time.Second

// maxProxyConnectBackoff caps the doubling dial backoff.
const maxProxyConnectBackoff = 8 * time.Second

// proxyAuthenticateChallenge is the challenge a 407 must carry (RFC 9110),
// answering a ConnectRefusalUnauthenticated refusal.
const proxyAuthenticateChallenge = `Basic realm="proxy"`

// maxEarlyClientBytes bounds what a client may send ahead of an established
// tunnel before the close-watch stops buffering. A client that opportunistically
// pipelines its TLS ClientHello with the CONNECT sends a few hundred bytes and
// then waits for the tunnel.
const maxEarlyClientBytes = 64 * 1024

// HttpProxySettings configures an HttpProxy. Take DefaultHttpProxySettings and
// adjust it; nothing is left to a zero value meaning "default".
type HttpProxySettings struct {
	// ProxyReadTimeout bounds each read on the data path. A tunnel idle for
	// longer is torn down — intentionally: a WAN connection with no heartbeat is
	// going to be dropped by the network anyway.
	ProxyReadTimeout time.Duration
	// ProxyWriteTimeout bounds each write.
	ProxyWriteTimeout time.Duration
	// ProxyIdleTimeout is the http server's keep-alive idle timeout.
	ProxyIdleTimeout time.Duration
	// ProxyConnectTimeout is the first backoff between upstream dial attempts.
	// Each retry doubles it, up to maxProxyConnectBackoff. It paces the retries;
	// ProxyConnectBudget bounds them. It is floored at minProxyConnectTimeout.
	ProxyConnectTimeout time.Duration
	// ProxyConnectBudget bounds every dial attempt and backoff of one CONNECT.
	// The dial callback's context carries it as a deadline, so a dial waiting
	// for its upstream ends with it too. A CONNECT that has not dialed within
	// it is answered 504. It is floored at minProxyConnectTimeout.
	ProxyConnectBudget time.Duration
	// ProxyTlsHandshakeTimeout applies to the plain-http proxy path only.
	ProxyTlsHandshakeTimeout time.Duration
	// MaxHttpBodyBytes caps the request body the plain-http path will buffer.
	MaxHttpBodyBytes int64

	// Log receives the periodic stats flush and panics. The data path itself never
	// logs. nil resolves to `connect.DefaultLogger()`.
	Log connect.Logger
	// StatsLogInterval is how often the data path's counters are flushed to the
	// log (only when they have changed). Zero disables the flush.
	StatsLogInterval time.Duration
}

func DefaultHttpProxySettings() *HttpProxySettings {
	return &HttpProxySettings{
		ProxyReadTimeout:  30 * time.Second,
		ProxyWriteTimeout: 15 * time.Second,
		ProxyIdleTimeout:  5 * time.Minute,
		// Pace transient dial failures, but retry soon enough to recover inside
		// ordinary client request deadlines. The previous 30-minute value came
		// from the old timeout semantics; after this field became a retry
		// interval, one recoverable dial error effectively became terminal for
		// every client.
		ProxyConnectTimeout: minProxyConnectTimeout,
		// Attempts start at 0, 1, 3, 7, 15 and 23 seconds, and the 504 comes
		// at 30. A CONNECT used to retry for the life of its client, and
		// clients that never hang up held tens of thousands of retrying
		// CONNECTs open (2026-10-30).
		ProxyConnectBudget:       30 * time.Second,
		ProxyTlsHandshakeTimeout: 30 * time.Second,
		MaxHttpBodyBytes:         2 * 1024 * 1024,
		StatsLogInterval:         DefaultStatsLogInterval,
	}
}

type HttpProxy struct {
	settings *HttpProxySettings
	stats    HttpStats
	drain    drainState

	// ConnectDialContextWithRequest is preferred over ConnectDialWithRequest.
	// The explicit context is the complete lifetime of this proxy attempt: for a
	// hijacked CONNECT it is canceled when the raw client connection closes, which
	// r.Context alone cannot observe after net/http hands ownership to the proxy.
	ConnectDialContextWithRequest func(ctx context.Context, r *http.Request, network string, addr string) (net.Conn, error)
	// ConnectDialWithRequest remains for callers that have not migrated to the
	// context-aware callback. New callers should use ConnectDialContextWithRequest
	// so an in-flight dial cannot outlive the client that requested it.
	ConnectDialWithRequest func(r *http.Request, network string, addr string) (net.Conn, error)
	GetTlsConfigForClient  func(*tls.ClientHelloInfo) (*tls.Config, error)
	// ReportDialOutcome, when set, is called once for each CONNECT and each
	// forwarded request when its dial phase ends, with how it ended and its
	// last attempt's error (DialOutcome): one outcome for a request however
	// many attempts its budget held. It runs on the request's goroutine before
	// the request is answered or relayed, so it must return promptly.
	ReportDialOutcome func(r *http.Request, outcome DialOutcome)
}

func NewHttpProxy(settings *HttpProxySettings) *HttpProxy {
	return &HttpProxy{
		settings: settings,
	}
}

func NewHttpProxyWithDefaults() *HttpProxy {
	return NewHttpProxy(DefaultHttpProxySettings())
}

func (self *HttpProxy) Settings() *HttpProxySettings {
	return self.settings
}

// ConnectRefusalClass is why a dial callback refused a request. The set is
// closed: each class has its own status and its own counter in HttpStats.
type ConnectRefusalClass int

const (
	// The request carries no credential the proxy accepts. Answered 407.
	ConnectRefusalUnauthenticated ConnectRefusalClass = iota + 1
	// The credential is valid but may not be used for this request, for
	// example from outside its ip lock. Answered 403.
	ConnectRefusalForbidden
	// The credential names a proxy that does not exist: unknown, removed or
	// expired. Answered 502.
	ConnectRefusalUnknownProxy
	// Every attempt was reset, by the destination or by a policy on the way
	// to it. Answered 502.
	ConnectRefusalReset
	// The destination name does not exist. Answered 502.
	ConnectRefusalNoSuchHost
	// The proxy has no way to the destination now, and will not have one
	// within the request's budget: for example a hosted device whose window
	// has held no exit for longer than its caller waits for one. Answered 503
	// at once, where a retry would only hold the request to the budget's 504.
	ConnectRefusalUnavailable
)

// ConnectRefusal is a dial failure that no retry can change. A dial callback
// returns one (see NewConnectRefusal), and the request is answered with the
// class's status at once instead of being retried.
type ConnectRefusal struct {
	Class ConnectRefusalClass
	Err   error
}

func NewConnectRefusal(class ConnectRefusalClass, err error) error {
	return &ConnectRefusal{
		Class: class,
		Err:   err,
	}
}

func (self *ConnectRefusal) Error() string {
	return self.Err.Error()
}

func (self *ConnectRefusal) Unwrap() error {
	return self.Err
}

// StatusCode is the status the refused request is answered with.
func (self *ConnectRefusal) StatusCode() int {
	switch self.Class {
	case ConnectRefusalUnauthenticated:
		return http.StatusProxyAuthRequired
	case ConnectRefusalForbidden:
		return http.StatusForbidden
	case ConnectRefusalUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadGateway
	}
}

func (self *HttpProxy) connectDial(ctx context.Context, r *http.Request, network string, addr string) (net.Conn, error) {
	if self.ConnectDialContextWithRequest != nil {
		return self.ConnectDialContextWithRequest(ctx, r, network, addr)
	}
	if self.ConnectDialWithRequest != nil {
		return self.ConnectDialWithRequest(r, network, addr)
	}
	return nil, fmt.Errorf("ConnectDialContextWithRequest is not configured")
}

// Stats returns the http data path's counters. Nothing on that path logs — a
// client picks the rate, so logging would let it drive unbounded server I/O — so
// these are how dial failures, aborts and dropped clients are observed. They are
// also flushed to the log on StatsLogInterval.
func (self *HttpProxy) Stats() HttpStatsSnapshot {
	return self.stats.Snapshot()
}

// Drain begins a graceful drain (PROXYDRAIN1.md §3.2): listeners close, new
// requests are refused with 503, and in-flight requests and tunnels keep
// relaying. The caller waits with `WaitIdle` (or a deadline) and then cancels
// the serve ctx, which remains the hard teardown for stragglers.
func (self *HttpProxy) Drain() {
	self.drain.Drain()
}

// ActiveCount reports the number of in-flight requests and tunnels.
func (self *HttpProxy) ActiveCount() int {
	return self.drain.ActiveCount()
}

// WaitIdle blocks until a drain has begun and no requests or tunnels are
// active, or ctx is done. It returns true when idle was reached.
func (self *HttpProxy) WaitIdle(ctx context.Context) bool {
	return self.drain.WaitIdle(ctx)
}

func (self *HttpProxy) logger() connect.Logger {
	if self.settings.Log != nil {
		return self.settings.Log
	}
	return connect.DefaultLogger()
}

func (self *HttpProxy) proxyConnectTimeout() time.Duration {
	if self.settings.ProxyConnectTimeout < minProxyConnectTimeout {
		return minProxyConnectTimeout
	}
	return self.settings.ProxyConnectTimeout
}

func (self *HttpProxy) proxyConnectBudget() time.Duration {
	if self.settings.ProxyConnectBudget < minProxyConnectTimeout {
		return minProxyConnectTimeout
	}
	return self.settings.ProxyConnectBudget
}

// budgetSpent reports whether a CONNECT's dial context has ended or its
// deadline has passed. An attempt with a timer of its own over the same time
// can end first, before the context's timer has run: the context then still
// reports no error, and the clock decides.
func budgetSpent(dialCtx context.Context) bool {
	if dialCtx.Err() != nil {
		return true
	}
	deadline, bounded := dialCtx.Deadline()
	return bounded && !time.Now().Before(deadline)
}

// Listens for plain http; the serving scope owns the listener until hard shutdown.
func (self *HttpProxy) ListenAndServe(ctx context.Context, network string, addr string) error {
	listenConfig := net.ListenConfig{}
	l, err := listenConfig.Listen(ctx, network, addr)
	if err != nil {
		return err
	}
	return self.serve(ctx, l, self.newPlainHttpServer(addr))
}

// Serves plain http on a listener the caller bound, for a caller that chooses
// the address or screens connections itself, such as a proxy bound to one
// interface address. From the call the serving scope owns the listener, as
// with ListenAndServe: it closes at hard shutdown, and a drain closes it.
func (self *HttpProxy) Serve(ctx context.Context, l net.Listener) error {
	return self.serve(ctx, l, self.newPlainHttpServer(l.Addr().String()))
}

func (self *HttpProxy) newPlainHttpServer(addr string) *http.Server {
	return &http.Server{
		Addr:         addr,
		Handler:      self,
		ReadTimeout:  self.settings.ProxyReadTimeout,
		WriteTimeout: self.settings.ProxyWriteTimeout,
		IdleTimeout:  self.settings.ProxyIdleTimeout,
		ErrorLog:     discardLog,
	}
}

// Listens for tls; certificate callbacks belong to the accepted connection lifetime.
func (self *HttpProxy) ListenAndServeTls(ctx context.Context, network string, addr string) error {
	tlsConfig := &tls.Config{GetConfigForClient: self.GetTlsConfigForClient}
	listenConfig := net.ListenConfig{}
	l, err := listenConfig.Listen(ctx, network, addr)
	if err != nil {
		return err
	}
	return self.serve(ctx, l, &http.Server{
		Addr:         addr,
		Handler:      self,
		TLSConfig:    tlsConfig,
		ReadTimeout:  self.settings.ProxyReadTimeout,
		WriteTimeout: self.settings.ProxyWriteTimeout,
		IdleTimeout:  self.settings.ProxyIdleTimeout,
		ErrorLog:     discardLog,
	})
}

// Serves an already-created listener with the public settings and graceful-drain policy.
func (self *HttpProxy) serve(ctx context.Context, l net.Listener, httpServer *http.Server) error {
	if !self.drain.registerListener(l) {
		return nil
	}
	defer self.drain.unregisterListener(l)
	runCtx, runCancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	var connections sync.WaitGroup
	var handlers sync.WaitGroup
	var stateLock sync.Mutex
	acceptHandlers := true
	handler := httpServer.Handler
	httpServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admitted := func() bool {
			stateLock.Lock()
			defer stateLock.Unlock()
			if !acceptHandlers {
				return false
			}
			handlers.Add(1)
			return true
		}()
		if !admitted {
			return
		}
		defer handlers.Done()
		handler.ServeHTTP(w, r)
	})
	connState := httpServer.ConnState
	httpServer.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			// net/http invokes StateNew before dispatch and before Serve can return.
			connections.Add(1)
		}
		if state == http.StateClosed || state == http.StateHijacked {
			// A hijacked connection is retained by the independently counted handler.
			defer connections.Done()
		}
		if connState != nil {
			connState(conn, state)
		}
	}
	defer func() {
		runCancel()
		func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			// Seal handler admission even if a dispatched http2 handler starts late.
			acceptHandlers = false
		}()
		workers.Wait()
		connections.Wait()
		handlers.Wait()
	}()
	httpServer.BaseContext = func(net.Listener) context.Context { return runCtx }
	workers.Add(1)
	go func() {
		defer workers.Done()
		connect.HandleError(func() {
			defer l.Close()
			defer httpServer.Close()
			<-runCtx.Done()
		})
	}()
	// Preserve the existing single plaintext flusher for a plaintext/tls pair.
	if httpServer.TLSConfig == nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			connect.HandleError(func() {
				logStatsPeriodically(runCtx, self.logger(), "[http]", self.settings.StatsLogInterval, self.Stats)
			})
		}()
	}
	var err error
	if httpServer.TLSConfig == nil {
		err = httpServer.Serve(l)
	} else {
		err = httpServer.ServeTLS(l, "", "")
	}
	if runCtx.Err() != nil {
		return nil
	}
	if self.drain.Draining() {
		// Keep established work alive until the caller ends its graceful drain.
		<-runCtx.Done()
		return nil
	}
	return err
}

func (self *HttpProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Refuse NEW requests during a drain — the accept side is already closed,
	// so these are requests pipelined on a kept-alive connection. In-flight
	// requests and established tunnels are unaffected; `Connection: close`
	// stops the client from parking more requests on this connection.
	if !self.drain.tryEnter() {
		w.Header().Set("Connection", "close")
		http.Error(w, "proxy is draining", http.StatusServiceUnavailable)
		return
	}
	defer self.drain.exit()

	// `http.ErrAbortHandler` is how a handler tells net/http to drop a response
	// whose head is already on the wire. `connect.HandleError` recovers every
	// panic, so it would swallow the sentinel and let a truncated body be framed
	// as a complete one; catch it here and re-raise it past the recover.
	var abort any
	connect.HandleError(func() {
		defer func() {
			if err := recover(); err != nil {
				if err == http.ErrAbortHandler {
					abort = err
					return
				}
				panic(err)
			}
		}()
		if r.Method == http.MethodConnect {
			self.handleHttps(w, r)
		} else {
			self.handleHttp(w, r)
		}
	})
	if abort != nil {
		panic(abort)
	}
}

func (self *HttpProxy) handleHttps(w http.ResponseWriter, r *http.Request) {
	hij, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	conn, clientRw, err := hij.Hijack()
	if err != nil {
		self.stats.ConnectHijackErrors.Add(1)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	handleCtx, handleCancel := context.WithCancel(r.Context())
	defer handleCancel()
	// Close the hijacked conn when the handler ends or the proxy shuts down.
	// context.AfterFunc does not hold a goroutine while it waits (unlike a
	// `select { case <-ctx.Done(): }` watcher), and a goroutine's stack is the
	// largest per-connection memory item at scale.
	joinClose := afterFuncAndJoin(handleCtx, func() {
		conn.Close()
	})
	defer func() {
		handleCancel()
		joinClose()
	}()

	// Anything net/http already buffered past the request belongs to the client's
	// stream (a client may pipeline bytes with the CONNECT rather than wait for
	// the 200). It must be taken now: see `drainBuffered`.
	buffered := drainBuffered(clientRw.Reader)

	// After Hijack, net/http no longer watches this connection: `hijackLocked`
	// aborts the background read whose failure would have canceled r.Context(),
	// and ServeHTTP has not returned, so the context is not canceled that way
	// either. Nothing else notices the client going away, so without an explicit
	// watch the dial retry below would never terminate for an unreachable
	// upstream — retrying forever and leaking this goroutine and the client fd.
	watch := watchClientClose(handleCtx, handleCancel, conn)
	defer func() {
		// A dial's Goexit still owns the already-started client reader.
		handleCancel()
		watch.stop()
	}()

	// One budget bounds every attempt and backoff. The dial context carries it,
	// so an attempt waiting on its upstream ends with it, and a CONNECT that
	// cannot dial inside it is answered rather than retried for the life of a
	// client that never hangs up.
	dialCtx, dialCancel := context.WithTimeout(handleCtx, self.proxyConnectBudget())
	defer dialCancel()

	// r.URL.Host contains both the host and port (if specified)
	var proxyConn net.Conn
	backoff := self.proxyConnectTimeout()
	for {
		reconnect := connect.NewPacedReconnect(backoff)
		// a panic in the dial ends this attempt, as for a forwarded request.
		// Unwound past here it closes the connection, which net/http no longer
		// answers for, with no status.
		proxyConn, err = connect.HandleError2(func() (net.Conn, error) {
			return self.connectDial(dialCtx, r, "tcp", r.URL.Host)
		}, func() (net.Conn, error) {
			return nil, errors.New("Unexpected error")
		})
		if err == nil {
			break
		}
		self.stats.ConnectDialErrors.Add(1)
		var refusal *ConnectRefusal
		if errors.As(err, &refusal) {
			// no retry can change a refusal
			self.stats.countRefusal(refusal.Class)
			self.reportDialOutcome(r, DialOutcome{End: DialEndRefused, Err: err})
			watch.stop()
			httpError(conn, refusal.StatusCode(), err)
			return
		}
		select {
		case <-dialCtx.Done():
		case <-reconnect.After():
		}
		// checked after the wait: an attempt that ended with the budget also
		// finds its backoff elapsed, and must not dial again
		if budgetSpent(dialCtx) {
			watch.stop()
			if handleCtx.Err() != nil {
				// the client dropped the CONNECT, or the proxy is shutting down
				self.stats.ConnectClientsGone.Add(1)
				self.reportDialOutcome(r, DialOutcome{End: DialEndClientGone, Err: err})
				httpError(conn, http.StatusBadGateway, err)
			} else {
				self.stats.ConnectTimeouts.Add(1)
				self.reportDialOutcome(r, DialOutcome{End: DialEndTimeout, Err: err})
				httpError(conn, http.StatusGatewayTimeout, err)
			}
			return
		}
		backoff = min(2*backoff, max(backoff, maxProxyConnectBackoff))
	}
	self.reportDialOutcome(r, DialOutcome{End: DialEndDialed})
	defer proxyConn.Close()

	// End the watch before the data phase and recover anything the client sent
	// early: those bytes are the head of the tunnel's client stream, and dropping
	// them would hang a client that pipelined its ClientHello with the CONNECT.
	early := watch.stop()

	_, err = conn.Write([]byte("HTTP/1.0 200 Connection established\r\n\r\n"))
	if err != nil {
		return
	}

	clientReader := newClientConnReader(conn, buffered, early)
	copyRw(handleCtx, handleCancel, clientReader, conn, proxyConn, proxyConn, self.settings.ProxyReadTimeout, self.settings.ProxyWriteTimeout)
}

func (self *HttpProxy) handleHttp(w http.ResponseWriter, r *http.Request) {
	// r.Header.Del("Accept-Encoding")
	// r.Header.Del("Proxy-Connection")
	// r.Header.Del("Proxy-Authenticate")
	// r.Header.Del("Proxy-Authorization")

	b := bytes.NewBuffer(nil)
	bodyReader := io.Reader(r.Body)
	if 0 < self.settings.MaxHttpBodyBytes {
		bodyReader = io.LimitReader(r.Body, self.settings.MaxHttpBodyBytes+1)
	}
	_, err := copyBufferWithTimeout(r.Context(), b, bodyReader, self.settings.ProxyReadTimeout, self.settings.ProxyWriteTimeout)
	if closeErr := r.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if 0 < self.settings.MaxHttpBodyBytes && self.settings.MaxHttpBodyBytes < int64(b.Len()) {
		self.stats.BodiesTooLarge.Add(1)
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return
	}
	bodyBytes := b.Bytes()

	handleCtx, handleCancel := context.WithCancel(r.Context())
	defer handleCancel()

	// dialFailed records that an attempt died before the request could reach the
	// origin, which makes the attempt safe to retry whatever the method.
	var dialFailed atomic.Bool
	// For the request's outcome: whether this attempt's dial returned a
	// connection, and the error of its failed dial.
	var dialed atomic.Bool
	var dialErr atomic.Pointer[error]
	dialOwner := newHttpDialOwner(handleCtx)

	tr := &http.Transport{
		DialContext: func(_ context.Context, network string, addr string) (net.Conn, error) {
			return dialOwner.dial(func(ctx context.Context) (net.Conn, error) {
				return connect.HandleError2(func() (net.Conn, error) {
					conn, err := self.connectDial(ctx, r, network, addr)
					if err != nil {
						dialFailed.Store(true)
						dialErr.Store(&err)
					} else {
						dialed.Store(true)
					}
					return conn, err
				}, func() (net.Conn, error) {
					dialFailed.Store(true)
					return nil, fmt.Errorf("Unexpected error")
				})
			})
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   self.settings.ProxyTlsHandshakeTimeout,
		ResponseHeaderTimeout: self.settings.ProxyReadTimeout,
	}
	// RoundTrip may return before its detached dial callback. Retain the
	// handler's drain admission until every callback and connection is retired.
	defer dialOwner.closeAndWait(tr.CloseIdleConnections)

	// The outcome of the request whose attempt ended in err: its failed dial's
	// error where it has one, the client's departure, or a dial that failed.
	failedOutcome := func(err error) DialOutcome {
		outcome := DialOutcome{End: DialEndFailed, Err: err}
		if failed := dialErr.Load(); failed != nil {
			outcome.Err = *failed
		}
		if handleCtx.Err() != nil {
			outcome.End = DialEndClientGone
		}
		return outcome
	}

	// The retries end with the connect budget, as a CONNECT's do. A client that
	// stays connected would otherwise hold its request for as long as it stays.
	// An attempt already under way is not cut short: it has its own bounds.
	attemptsEndTime := time.Now().Add(self.proxyConnectBudget())

	var response *http.Response
	for {
		dialFailed.Store(false)
		dialed.Store(false)
		dialErr.Store(nil)
		r2 := cloneProxyRequest(handleCtx, r, bodyBytes)
		reconnect := connect.NewPacedReconnect(self.proxyConnectTimeout())
		response, err = tr.RoundTrip(r2)
		if err == nil {
			break
		}
		if dialFailed.Load() {
			self.stats.RequestDialErrors.Add(1)
			var refusal *ConnectRefusal
			if errors.As(err, &refusal) {
				// no retry can change a refusal
				self.stats.countRefusal(refusal.Class)
				refused := failedOutcome(err)
				refused.End = DialEndRefused
				self.reportDialOutcome(r, refused)
				if refusal.StatusCode() == http.StatusProxyAuthRequired {
					w.Header().Set("Proxy-Authenticate", proxyAuthenticateChallenge)
				}
				http.Error(w, err.Error(), refusal.StatusCode())
				return
			}
		}
		if !dialFailed.Load() && !dialed.Load() && handleCtx.Err() == nil {
			// The transport refused the request itself, before any dial: it has no
			// absolute url, or a scheme this proxy does not speak. Every retry
			// would be refused alike.
			self.stats.RequestsUnsendable.Add(1)
			self.reportDialOutcome(r, failedOutcome(err))
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !dialFailed.Load() && !isReplayable(r) {
			self.stats.RequestsNotReplayed.Add(1)
			// a request dialed and sent ended its dial phase dialed, whatever
			// the origin did with it
			if dialed.Load() {
				self.reportDialOutcome(r, DialOutcome{End: DialEndDialed})
			} else {
				self.reportDialOutcome(r, failedOutcome(err))
			}
			// RoundTrip can fail after the request was fully sent, so a
			// non-idempotent request may already have taken effect at the origin.
			// Replaying it could duplicate that effect: fail instead of retrying.
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		select {
		case <-handleCtx.Done():
			// the client left, or the proxy is shutting down
			self.reportDialOutcome(r, failedOutcome(err))
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		case <-reconnect.After():
		}
		if !time.Now().Before(attemptsEndTime) {
			self.stats.RequestTimeouts.Add(1)
			if dialed.Load() {
				self.reportDialOutcome(r, DialOutcome{End: DialEndDialed})
			} else {
				outcome := failedOutcome(err)
				if outcome.End == DialEndFailed {
					outcome.End = DialEndTimeout
				}
				self.reportDialOutcome(r, outcome)
			}
			http.Error(w, err.Error(), http.StatusGatewayTimeout)
			return
		}
	}
	self.reportDialOutcome(r, DialOutcome{End: DialEndDialed})
	defer response.Body.Close()

	isUpgrade := response.StatusCode == http.StatusSwitchingProtocols
	proxyRw, isRw := response.Body.(io.ReadWriter)

	if isUpgrade && !isRw {
		self.stats.UpgradeErrors.Add(1)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}

	h := w.Header()
	for k := range w.Header() {
		h.Del(k)
	}
	for k, vs := range response.Header {
		h[k] = vs
	}
	w.WriteHeader(response.StatusCode)

	if isUpgrade {
		hij, ok := w.(http.Hijacker)
		if !ok {
			return
		}

		conn, clientRw, err := hij.Hijack()
		if err != nil {
			return
		}
		joinClose := afterFuncAndJoin(handleCtx, func() {
			conn.Close()
		})
		defer func() {
			handleCancel()
			joinClose()
		}()

		// proxyRw is net/http's upgrade body: it supports no deadlines at all, so
		// the only thing that can unblock a read parked on it is closing it. The
		// relay does exactly that on cancellation — without it, this goroutine and
		// the upstream conn would leak permanently on every abandoned upgrade.
		clientReader := newClientConnReader(conn, drainBuffered(clientRw.Reader))
		copyRw(handleCtx, handleCancel, clientReader, conn, proxyRw, proxyRw, self.settings.ProxyReadTimeout, self.settings.ProxyWriteTimeout)
	} else {
		var flush func()

		// net/http moves Transfer-Encoding out of the header map and into
		// response.TransferEncoding, so testing the header for "chunked" never
		// matches and every streaming response would sit in the write buffer.
		streaming := slices.Contains(response.TransferEncoding, "chunked") ||
			response.ContentLength < 0 ||
			strings.HasPrefix(strings.ToLower(h.Get("content-type")), "text/event-stream")
		if streaming {
			if f, ok := w.(http.Flusher); ok {
				flush = f.Flush
			}
		}
		_, err := copyBufferWithTimeoutAndFlush(handleCtx, w, response.Body, self.settings.ProxyReadTimeout, self.settings.ProxyWriteTimeout, flush)
		if err != nil {
			// The head and part of the body are already on the wire, so an error
			// response can no longer be sent: http.Error would append its text to
			// the body the client is already reading, and for a chunked response
			// net/http would then frame that corrupted body as complete. Abort so
			// the client sees a truncated response instead of a silently wrong one.
			panic(http.ErrAbortHandler)
		}
	}
}

// isReplayable reports whether a failed request may be retried. It mirrors
// net/http's own replay rule: only methods without side effects, unless the
// caller explicitly marks the request idempotent.
func isReplayable(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	// non-standard, but widely used to mean "this POST is safe to retry"
	return r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-Idempotency-Key") != ""
}

// clientWatch watches a hijacked client connection for close while the proxy is
// still dialing upstream, and cancels the handler when the client goes away.
// net/http cannot do this for a hijacked connection (see handleHttps), and
// without it the dial retry has no exit.
//
// The watch reads from the client, so it also captures whatever the client sent
// early rather than waiting for the tunnel; stop returns those bytes so they can
// be replayed at the head of the tunnel instead of being lost.
type clientWatch struct {
	conn net.Conn
	done chan struct{}
	// stopping distinguishes the read error that `stop` induces on purpose from a
	// real client disconnect. Without it, ending the watch would look exactly like
	// the client going away and would cancel the tunnel it just established.
	stopOnce sync.Once
	stopping atomic.Bool
	early    []byte
}

// watchClientClose reads the raw hijacked conn, NOT the hijacked bufio.Reader:
// after a hijack net/http's connReader returns ErrHijacked for any read past
// what it had already buffered, which would look exactly like an instant client
// disconnect. The buffered bytes are taken separately, by `drainBuffered`.
func watchClientClose(ctx context.Context, cancel context.CancelFunc, conn net.Conn) *clientWatch {
	watch := &clientWatch{
		conn: conn,
		done: make(chan struct{}),
	}
	go func() {
		defer close(watch.done)
		connect.HandleError(func() {
			buf := make([]byte, 4096)
			for {
				n, err := conn.Read(buf)
				if 0 < n {
					watch.early = append(watch.early, buf[:n]...)
					if maxEarlyClientBytes <= len(watch.early) {
						// the client is demonstrably alive; stop buffering it
						return
					}
				}
				if err != nil {
					if !watch.stopping.Load() && ctx.Err() == nil {
						// the client dropped before the tunnel was established
						cancel()
					}
					return
				}
			}
		})
	}()
	return watch
}

// stop ends the watch and returns any bytes the client sent early. It is safe to
// call whether the watch is still blocked in a read or has already exited.
func (self *clientWatch) stop() []byte {
	self.stopOnce.Do(func() {
		self.stopping.Store(true)
		self.conn.SetReadDeadline(aLongTimeAgo)
		<-self.done
		self.conn.SetReadDeadline(time.Time{})
	})
	return self.early
}

// drainBuffered takes the bytes net/http had already read from the client beyond
// the request itself. They must be recovered here: the hijacked bufio.Reader can
// only yield what it has buffered (reading past it hits net/http's connReader,
// which returns ErrHijacked), so the tunnel reads the rest of the stream from the
// raw conn and would otherwise drop these bytes entirely.
func drainBuffered(reader *bufio.Reader) []byte {
	n := reader.Buffered()
	if n == 0 {
		return nil
	}
	buffered := make([]byte, n)
	if _, err := io.ReadFull(reader, buffered); err != nil {
		return nil
	}
	return buffered
}

// clientConnReader is the tunnel's client-side reader: the bytes the client sent
// before the tunnel came up, followed by the rest of the connection. It keeps
// SetReadDeadline working (io.MultiReader does not forward it), which the relay
// needs both to apply read timeouts and to force a blocked read to return on
// teardown.
type clientConnReader struct {
	io.Reader
	conn net.Conn
}

func (self clientConnReader) SetReadDeadline(t time.Time) error {
	return self.conn.SetReadDeadline(t)
}

// newClientConnReader prepends the given byte chunks, in order, ahead of the
// connection itself.
func newClientConnReader(conn net.Conn, chunks ...[]byte) clientConnReader {
	readers := []io.Reader{}
	for _, chunk := range chunks {
		if 0 < len(chunk) {
			readers = append(readers, bytes.NewReader(chunk))
		}
	}
	if len(readers) == 0 {
		return clientConnReader{Reader: conn, conn: conn}
	}
	readers = append(readers, conn)
	return clientConnReader{Reader: io.MultiReader(readers...), conn: conn}
}

func cloneProxyRequest(ctx context.Context, r *http.Request, bodyBytes []byte) *http.Request {
	r2 := r.Clone(ctx)
	r2.RequestURI = ""
	r2.Header = r.Header.Clone()
	removeProxyRequestHeaders(r2.Header)
	if len(bodyBytes) == 0 {
		r2.Body = http.NoBody
		r2.GetBody = func() (io.ReadCloser, error) {
			return http.NoBody, nil
		}
		r2.ContentLength = 0
	} else {
		r2.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		r2.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytes)), nil
		}
		r2.ContentLength = int64(len(bodyBytes))
	}
	return r2
}

func removeProxyRequestHeaders(h http.Header) {
	h.Del("Proxy-Authenticate")
	h.Del("Proxy-Authorization")
	h.Del("Proxy-Connection")
}

// for a hijacked connection
func httpError(w io.Writer, statusCode int, err error) error {
	errorMessage := err.Error()
	// a 407 must carry the challenge the client answers
	challenge := ""
	if statusCode == http.StatusProxyAuthRequired {
		challenge = fmt.Sprintf("Proxy-Authenticate: %s\r\n", proxyAuthenticateChallenge)
	}
	errStr := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\n%sContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
		statusCode,
		http.StatusText(statusCode),
		challenge,
		len(errorMessage),
		errorMessage,
	)
	_, writeErr := io.WriteString(w, errStr)
	return writeErr
}

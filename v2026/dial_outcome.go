package proxy

import (
	"net/http"

	"github.com/urnetwork/connect/v2026"
)

// DialEnd is how one request's dial phase ended.
type DialEnd int

const (
	// A dial returned the connection the request goes on with.
	DialEndDialed DialEnd = iota + 1
	// A dial callback refused the request (ConnectRefusal), and the request
	// was answered at once.
	DialEndRefused
	// The client left, or the proxy shut down, before a dial returned a
	// connection.
	DialEndClientGone
	// The request's dial budget ran out.
	DialEndTimeout
	// A dial failed and the request is not dialed again: a SOCKS request or
	// UDP flow, which is dialed once.
	DialEndFailed
)

func (self DialEnd) String() string {
	switch self {
	case DialEndDialed:
		return "dialed"
	case DialEndRefused:
		return "refused"
	case DialEndClientGone:
		return "client_gone"
	case DialEndTimeout:
		return "timeout"
	case DialEndFailed:
		return "failed"
	default:
		return "unknown"
	}
}

// DialOutcome is reported once for each request the proxy dials for, when its
// dial phase ends (HttpProxy.ReportDialOutcome, SocksProxy.ReportDialOutcome):
// an HTTP CONNECT, a forwarded HTTP request, a SOCKS CONNECT, or one UDP flow
// of a SOCKS association. A request retried several times inside its budget
// reports once, with its last attempt's error. A request answered before it
// dials (a failed hijack, a draining proxy, a SOCKS sign-in the proxy
// refuses) reports nothing.
type DialOutcome struct {
	End DialEnd
	// The last dial attempt's error, as the dial callback returned it; nil
	// for DialEndDialed. A client that left during the wait between attempts
	// leaves the attempt before the wait's error here.
	Err error
}

// Reports one request's outcome to the callback, recovering a panic in it, so
// the request is answered whatever the callback does.
func (self *HttpProxy) reportDialOutcome(r *http.Request, outcome DialOutcome) {
	report := self.ReportDialOutcome
	if report == nil {
		return
	}
	connect.HandleError(func() {
		report(r, outcome)
	})
}

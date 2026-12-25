package proxy

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
)

// Sends a SOCKS5 CONNECT request without reading its reply.
func (tc *testClient) sendConnect(dst *AddrSpec) {
	tc.t.Helper()
	b := []byte{socksVersion, cmdConnect, 0x00}
	b = appendAddrSpec(b, dst)
	tc.mustWrite(b)
}

// Serves one connection of s over a pipe inside the caller's bubble. It
// returns the client's end and the connection's completion.
func serveSocksInBubble(ctx context.Context, s *socksServer) (net.Conn, <-chan struct{}) {
	client, accepted := net.Pipe()
	served := make(chan struct{})
	go func() {
		defer close(served)
		s.ServeConn(ctx, accepted)
	}()
	return client, served
}

// A client that hangs up while its CONNECT dials ends the dial: the dial's
// context is canceled when the client leaves. The dial ran on the server's
// own context, so a dial waiting for its upstream (a hosted device's wait for
// an exit) ran on to its own deadline, 30 s in the hosted proxy, after every
// abandoned request.
func TestSocksConnectDialEndsWhenTheClientLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dialing := make(chan struct{})
		dialEnded := make(chan error, 1)
		s := &socksServer{
			settings:  testSettings(),
			ValidUser: allowAll,
			Dial: func(ctx context.Context, req *Request, network, addr string) (net.Conn, error) {
				close(dialing)
				// a dial that waits on its context, as a device's route wait does
				<-ctx.Done()
				dialEnded <- ctx.Err()
				return nil, ctx.Err()
			},
		}
		serverCtx, cancelServer := context.WithCancel(context.Background())
		defer cancelServer()
		client, served := serveSocksInBubble(serverCtx, s)
		tc := &testClient{t: t, conn: client}
		tc.negotiateUserPass("u", "p")
		tc.sendConnect(&AddrSpec{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 443})
		<-dialing

		client.Close()
		synctest.Wait()
		select {
		case err := <-dialEnded:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("the dial ended with %v, want its context canceled", err)
			}
		default:
			t.Fatal("the dial ran on after its client left")
		}
		<-served
	})
}

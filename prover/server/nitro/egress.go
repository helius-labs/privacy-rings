package nitro

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/mdlayher/vsock"
)

type routeKey struct {
	host string
	port uint16
}

// VsockDialer opens a stream connection to (cid, port) over AF_VSOCK.
type VsockDialer func(ctx context.Context, cid, port uint32) (net.Conn, error)

// NewEgressDialer returns a net.DialContext function that routes only measured
// (host, port) pairs to the parent EC2 instance's vsock-proxy ports and fails
// closed for any other destination. TLS SNI and certificate verification still
// operate on the real origin hostname without DNS or /etc/hosts.
func NewEgressDialer(routes []Route, dial VsockDialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dial == nil {
		dial = dialVsock
	}
	table := make(map[routeKey]uint32, len(routes))
	for _, r := range routes {
		table[routeKey{host: strings.ToLower(r.Host), port: r.Port}] = r.VsockPort
	}
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("nitro egress invalid address %q: %w", addr, err)
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("nitro egress invalid port in %q", addr)
		}
		vsockPort, ok := table[routeKey{host: strings.ToLower(host), port: uint16(portNum)}]
		if !ok {
			return nil, fmt.Errorf("nitro egress refused: %s is not in measured routes", addr)
		}
		return dial(ctx, ParentCID, vsockPort)
	}
}

// InstallEgressTransport replaces http.DefaultTransport with a transport that
// dials measured Nitro egress routes over AF_VSOCK. Must run before HTTP
// clients (indexed resolver, key downloader, KMS client) clone or use
// http.DefaultTransport.
func InstallEgressTransport(routes []Route) error {
	if len(routes) == 0 {
		return errors.New("nitro egress transport requires at least one route")
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return fmt.Errorf("http.DefaultTransport has unexpected type %T", http.DefaultTransport)
	}
	transport := base.Clone()
	transport.Proxy = nil
	transport.DialContext = NewEgressDialer(routes, nil)
	http.DefaultTransport = transport
	return nil
}

func dialVsock(ctx context.Context, cid, port uint32) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := vsock.Dial(cid, port, nil)
		ch <- result{conn: conn, err: err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		return r.conn, r.err
	}
}

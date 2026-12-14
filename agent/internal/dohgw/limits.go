package dohgw

import (
	"net"
	"net/netip"
	"sync"
)

// limitListener bounds concurrent connections in total and per client address.
// A connection over a limit is closed immediately, before any TLS work.
type limitListener struct {
	net.Listener
	total  chan struct{}
	perIP  int
	mu     sync.Mutex
	counts map[netip.Addr]int
}

func newLimitListener(l net.Listener, total, perIP int) *limitListener {
	return &limitListener{Listener: l, total: make(chan struct{}, total), perIP: perIP, counts: map[netip.Addr]int{}}
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var ip netip.Addr
		if ap, perr := netip.ParseAddrPort(c.RemoteAddr().String()); perr == nil {
			ip = ap.Addr().Unmap()
		}
		select {
		case l.total <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		l.mu.Lock()
		if l.counts[ip] >= l.perIP {
			l.mu.Unlock()
			<-l.total
			_ = c.Close()
			continue
		}
		l.counts[ip]++
		l.mu.Unlock()
		return &limitConn{Conn: c, release: func() {
			l.mu.Lock()
			if l.counts[ip]--; l.counts[ip] <= 0 {
				delete(l.counts, ip)
			}
			l.mu.Unlock()
			<-l.total
		}}, nil
	}
}

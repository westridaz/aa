package adminaccess

import (
	"crypto/tls"
	"os"
	"sync"
	"time"
)

// certCache loads the managed certificate pair from disk and reloads it when the files change, so a renewal
// reaches new connections without restarting the listener. The pair is the agent's validated live generation.
type certCache struct {
	cert, key string
	mu        sync.Mutex
	mt        time.Time
	pair      *tls.Certificate
}

func newCertCache(cert, key string) *certCache { return &certCache{cert: cert, key: key} }

func (c *certCache) check() error { _, err := c.load(); return err }

func (c *certCache) load() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fi, err := os.Stat(c.cert)
	if err != nil {
		return nil, err
	}
	if c.pair != nil && fi.ModTime().Equal(c.mt) {
		return c.pair, nil
	}
	p, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		return nil, err
	}
	c.pair, c.mt = &p, fi.ModTime()
	return c.pair, nil
}

func (c *certCache) get(*tls.ClientHelloInfo) (*tls.Certificate, error) { return c.load() }

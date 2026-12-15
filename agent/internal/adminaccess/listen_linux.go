//go:build linux

package adminaccess

import (
	"context"
	"fmt"
	"net"
	"syscall"
)

func listenReal(network, addr string, freebind bool) (net.Listener, error) {
	lc := net.ListenConfig{}
	if freebind {
		lc.Control = func(network, _ string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				if network == "tcp6" {
					serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 78 /* IPV6_FREEBIND */, 1)
				} else {
					serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 15 /* IP_FREEBIND */, 1)
				}
			})
			if err != nil {
				return err
			}
			return serr
		}
	}
	return lc.Listen(context.Background(), network, addr)
}

var _ = fmt.Sprint

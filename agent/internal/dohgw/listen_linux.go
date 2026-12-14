//go:build linux

package dohgw

import (
	"net"
	"syscall"
)

// control sets IP_FREEBIND / IPV6_FREEBIND so a VIP can be bound before the
// address is assigned (boot ordering), without ever binding a wildcard.
func control(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		const ipFreebind, ipv6Freebind = 15, 78
		if network == "tcp6" {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6Freebind, 1)
		} else {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipFreebind, 1)
		}
	})
	if err != nil {
		return err
	}
	return serr
}

func listenConfig() net.ListenConfig { return net.ListenConfig{Control: control} }

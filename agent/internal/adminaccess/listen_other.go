//go:build !linux

package adminaccess

import (
	"context"
	"net"
)

func listenReal(network, addr string, _ bool) (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(context.Background(), network, addr)
}

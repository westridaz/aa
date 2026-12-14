//go:build !linux

package dohgw

import (
	"errors"
	"net"
)

// peerUID cannot be determined here, so every peer is refused: the control socket only works on Linux.
func peerUID(net.Conn) (int, error) {
	return -1, errors.New("peer credentials are not available on this platform")
}

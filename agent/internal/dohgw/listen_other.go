//go:build !linux

package dohgw

import "net"

func listenConfig() net.ListenConfig { return net.ListenConfig{} }

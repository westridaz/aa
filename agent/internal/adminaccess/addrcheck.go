package adminaccess

import (
	"fmt"
	"net"
	"net/netip"
)

// checkAddrReal refuses an address that must not carry administration:
//
//   - a direct listener must bind an address assigned to a real (non-loopback) interface of this host. A
//     backend holds its VIPs on lo for direct routing, so this is what keeps management off a client-facing VIP;
//   - a vip listener may bind an address this host does not own yet (a director that is not the VIP owner),
//     but never a loopback interface address.
func checkAddrReal(l Listener) error {
	want, err := netip.ParseAddr(l.Bind)
	if err != nil {
		return err
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	found := false
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, _ := netip.AddrFromSlice(ipn.IP)
			if ip.Unmap() != want.Unmap() {
				continue
			}
			found = true
			if ifc.Flags&net.FlagLoopback != 0 {
				return fmt.Errorf("%s is assigned to the loopback interface (a VIP on this host?); administration is never served on a client-facing VIP of a backend", l.Bind)
			}
		}
	}
	if !found && l.Kind == KindDirect {
		return fmt.Errorf("%s is not assigned to this host", l.Bind)
	}
	return nil
}

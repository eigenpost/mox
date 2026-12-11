package mox

import (
	"net"
	"net/netip"

	"github.com/mjl-/mox/moxio"
)

// TrustedProxy returns whether ip is one of the configured TrustedProxies.
func TrustedProxy(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, p := range Conf.Static.TrustedProxyPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ProxyRemoteIP returns the IP of the client that connection nc is for. If peer,
// the address nc comes from, is a trusted proxy, nc must start with a PROXY
// protocol version 2 header, and the client IP from that header is returned with
// proxied true. For a LOCAL header, or a peer that isn't a trusted proxy, peer is
// returned. An error means a trusted proxy did not send a valid header, and the
// connection must be closed.
func ProxyRemoteIP(nc net.Conn, peer net.IP) (remoteIP net.IP, proxied bool, err error) {
	if !TrustedProxy(peer) {
		return peer, false, nil
	}
	addr, err := moxio.ReadProxyHeader(nc)
	if err != nil {
		return nil, false, err
	} else if addr == nil {
		return peer, false, nil
	}
	return addr.IP, true, nil
}

// LocalConn returns whether both ends of nc are on the loopback interface: the
// peer is a program on this machine, and what it sends crosses no network. A
// client address from a PROXY header plays no part.
func LocalConn(nc net.Conn) bool {
	local, ok := nc.LocalAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	remote, ok := nc.RemoteAddr().(*net.TCPAddr)
	return ok && local.IP.IsLoopback() && remote.IP.IsLoopback()
}

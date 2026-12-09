package moxio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// ErrProxyHeader is returned for a missing, malformed or unsupported PROXY
// protocol header.
var ErrProxyHeader = errors.New("bad proxy protocol header")

// proxySignature starts every PROXY protocol version 2 header.
var proxySignature = []byte("\r\n\r\n\x00\r\nQUIT\n")

// proxyHeaderTimeout is how long ReadProxyHeader waits for the header. Variable
// for tests.
var proxyHeaderTimeout = 5 * time.Second

// ReadProxyHeader reads a PROXY protocol version 2 header from conn, as sent
// by a proxy that connects on behalf of a client, and returns the address of
// that client. For a LOCAL header, for connections the proxy makes on its own
// behalf (e.g. health checks), it returns a nil address and the peer's own
// address should be used.
//
// Only TCP over IPv4 and IPv6 is accepted. Version 1 (text) headers, UDP and unix
// socket addresses are refused. Exactly the bytes of the header are read, so data
// following it, such as a TLS handshake, is left on conn. A read deadline is set
// while reading the header and cleared afterwards.
func ReadProxyHeader(conn net.Conn) (*net.TCPAddr, error) {
	if err := conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout)); err != nil {
		return nil, fmt.Errorf("setting read deadline: %w", err)
	}
	addr, err := readProxyHeader(conn)
	if xerr := conn.SetReadDeadline(time.Time{}); xerr != nil && err == nil {
		err = fmt.Errorf("clearing read deadline: %w", xerr)
	}
	return addr, err
}

func readProxyHeader(r io.Reader) (*net.TCPAddr, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("%w: reading header: %w", ErrProxyHeader, err)
	}
	if bytes.HasPrefix(hdr[:], []byte("PROXY ")) {
		return nil, fmt.Errorf("%w: version 1 not supported", ErrProxyHeader)
	}
	if !bytes.Equal(hdr[:12], proxySignature) {
		return nil, fmt.Errorf("%w: missing signature", ErrProxyHeader)
	}
	if version := hdr[12] >> 4; version != 2 {
		return nil, fmt.Errorf("%w: version %d not supported", ErrProxyHeader, version)
	}
	command := hdr[12] & 0x0f
	family := hdr[13] >> 4
	transport := hdr[13] & 0x0f

	// The rest of the header: addresses followed by optional TLVs that we skip.
	buf := make([]byte, binary.BigEndian.Uint16(hdr[14:16]))
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("%w: reading addresses: %w", ErrProxyHeader, err)
	}

	switch command {
	case 0x0:
		// LOCAL: the proxy speaks for itself, any address block is ignored.
		return nil, nil
	case 0x1:
		// PROXY, handled below.
	default:
		return nil, fmt.Errorf("%w: unknown command %d", ErrProxyHeader, command)
	}

	if transport != 0x1 {
		return nil, fmt.Errorf("%w: transport %d not supported, only tcp", ErrProxyHeader, transport)
	}
	var ipSize int
	switch family {
	case 0x1:
		ipSize = net.IPv4len
	case 0x2:
		ipSize = net.IPv6len
	default:
		return nil, fmt.Errorf("%w: address family %d not supported, only ipv4 and ipv6", ErrProxyHeader, family)
	}
	// Source and destination address, source and destination port.
	if len(buf) < 2*ipSize+4 {
		return nil, fmt.Errorf("%w: address block too short", ErrProxyHeader)
	}
	ip := make(net.IP, ipSize)
	copy(ip, buf[:ipSize])
	port := binary.BigEndian.Uint16(buf[2*ipSize:])
	return &net.TCPAddr{IP: ip, Port: int(port)}, nil
}

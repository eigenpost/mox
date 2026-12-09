package moxio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// proxyHeader builds a version 2 header with the version/command byte vc,
// family/transport byte ft, and address block addrs.
func proxyHeader(vc, ft byte, addrs []byte) []byte {
	b := append([]byte{}, proxySignature...)
	b = append(b, vc, ft)
	b = binary.BigEndian.AppendUint16(b, uint16(len(addrs)))
	return append(b, addrs...)
}

func addrBlock(src, dst net.IP, sport, dport uint16) []byte {
	var b []byte
	b = append(b, src...)
	b = append(b, dst...)
	b = binary.BigEndian.AppendUint16(b, sport)
	return binary.BigEndian.AppendUint16(b, dport)
}

func TestReadProxyHeader(t *testing.T) {
	src4 := net.ParseIP("198.51.100.7").To4()
	dst4 := net.ParseIP("127.0.0.1").To4()
	src6 := net.ParseIP("2001:db8::7")
	dst6 := net.ParseIP("::1")
	v4 := addrBlock(src4, dst4, 50123, 993)
	v6 := addrBlock(src6, dst6, 50124, 143)
	tlv := []byte{0x04, 0x00, 0x02, 'h', 'i'} // A NOOP TLV, skipped.

	cases := []struct {
		name   string
		header []byte
		addr   string // Empty for LOCAL.
		err    bool
	}{
		{"proxy tcp4", proxyHeader(0x21, 0x11, v4), "198.51.100.7:50123", false},
		{"proxy tcp6", proxyHeader(0x21, 0x21, v6), "[2001:db8::7]:50124", false},
		{"proxy tcp4 with tlv", proxyHeader(0x21, 0x11, append(append([]byte{}, v4...), tlv...)), "198.51.100.7:50123", false},
		{"local unspec", proxyHeader(0x20, 0x00, nil), "", false},
		{"local with addresses", proxyHeader(0x20, 0x11, v4), "", false},
		{"v1", []byte("PROXY TCP4 198.51.100.7 127.0.0.1 50123 993\r\n"), "", true},
		{"garbage", []byte("a1 LOGIN alice@example.com secret\r\n"), "", true},
		{"empty", nil, "", true},
		{"truncated signature", proxySignature[:8], "", true},
		{"truncated addresses", proxyHeader(0x21, 0x11, v4)[:20], "", true},
		{"short address block", proxyHeader(0x21, 0x11, v4[:8]), "", true},
		{"version 1 binary", proxyHeader(0x11, 0x11, v4), "", true},
		{"unknown command", proxyHeader(0x22, 0x11, v4), "", true},
		{"udp4", proxyHeader(0x21, 0x12, v4), "", true},
		{"udp6", proxyHeader(0x21, 0x22, v6), "", true},
		{"unix stream", proxyHeader(0x21, 0x31, make([]byte, 216)), "", true},
		{"unspec family with proxy", proxyHeader(0x21, 0x00, nil), "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The bytes after the header must stay unread.
			rest := []byte("\x16\x03\x01rest")
			r := bytes.NewReader(append(append([]byte{}, c.header...), rest...))
			addr, err := readProxyHeader(r)
			if c.err {
				if err == nil || !errors.Is(err, ErrProxyHeader) {
					t.Fatalf("got err %v, expected ErrProxyHeader", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("read header: %v", err)
			}
			if c.addr == "" && addr != nil {
				t.Fatalf("got address %s for local, expected none", addr)
			} else if c.addr != "" && (addr == nil || addr.String() != c.addr) {
				t.Fatalf("got address %v, expected %s", addr, c.addr)
			}
			if left, _ := io.ReadAll(r); !bytes.Equal(left, rest) {
				t.Fatalf("data after header %q, expected %q", left, rest)
			}
		})
	}
}

func TestReadProxyHeaderDeadline(t *testing.T) {
	defer func(d time.Duration) { proxyHeaderTimeout = d }(proxyHeaderTimeout)
	proxyHeaderTimeout = 50 * time.Millisecond

	// A peer that sends nothing times out.
	server, client := net.Pipe()
	defer client.Close()
	_, err := ReadProxyHeader(server)
	if !errors.Is(err, ErrProxyHeader) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got err %v, expected timeout", err)
	}
	server.Close()

	// After a header, the deadline is cleared: a later slow read still succeeds.
	server, client = net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		client.Write(proxyHeader(0x21, 0x11, addrBlock(net.IPv4(198, 51, 100, 7).To4(), net.IPv4(127, 0, 0, 1).To4(), 1, 2)))
		time.Sleep(2 * proxyHeaderTimeout)
		client.Write([]byte("x"))
	}()
	addr, err := ReadProxyHeader(server)
	if err != nil || addr.IP.String() != "198.51.100.7" {
		t.Fatalf("got %v, %v", addr, err)
	}
	buf := make([]byte, 1)
	if _, err := server.Read(buf); err != nil {
		t.Fatalf("read after header: %v", err)
	}
}

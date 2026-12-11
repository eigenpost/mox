package ratelimit

import (
	"net"
	"testing"
	"time"
)

func TestExemptLoopback(t *testing.T) {
	defer func() { ExemptLoopback = false }()

	tm := time.Now()
	newLimiter := func() *Limiter {
		return &Limiter{WindowLimits: []WindowLimit{{Window: time.Minute, Limits: [3]int64{1, 1, 1}}}}
	}

	for _, s := range []string{"127.0.0.1", "127.1.2.3", "::1"} {
		ip := net.ParseIP(s)

		ExemptLoopback = false
		l := newLimiter()
		if !l.Add(ip, tm, 1) || l.Add(ip, tm, 1) {
			t.Fatalf("%s: limited as any ip when not exempted", s)
		}

		ExemptLoopback = true
		l = newLimiter()
		for i := range 5 {
			if !l.Add(ip, tm, 1) || !l.CanAdd(ip, tm, 1) {
				t.Fatalf("%s: limited on attempt %d while exempted", s, i)
			}
		}
	}

	// Other addresses stay limited.
	l := newLimiter()
	ip := net.ParseIP("192.0.2.1")
	if !l.Add(ip, tm, 1) || l.Add(ip, tm, 1) {
		t.Fatalf("non-loopback ip not limited while loopback is exempted")
	}
}

func TestProxiedNotExempt(t *testing.T) {
	defer func() { ExemptLoopback = false }()
	ExemptLoopback = true

	tm := time.Now()
	l := &Limiter{WindowLimits: []WindowLimit{{Window: time.Minute, Limits: [3]int64{1, 1, 1}}}}
	ip := net.ParseIP("127.0.0.1")
	if !l.CanAddProxied(ip, tm, 1) || !l.AddProxied(ip, tm, 1) {
		t.Fatalf("proxied loopback ip limited on first attempt")
	}
	if l.CanAddProxied(ip, tm, 1) || l.AddProxied(ip, tm, 1) {
		t.Fatalf("proxied loopback ip exempted")
	}
	// The proxy's own connections stay exempt.
	if !l.Add(ip, tm, 1) {
		t.Fatalf("loopback ip not exempted")
	}
}

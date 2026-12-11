package identity

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Authenticator apps: RFC 6238 with SHA-1, 30 second steps and 6 digits, what
// every app supports.
const (
	totpPeriod = 30
	totpDigits = 6
	totpDrift  = 1 // Steps either way, for clocks that are a bit off.
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// totpCode returns the code for a time step.
func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, v%1000000)
}

// totpMatch returns the time step a code matches at t, allowing totpDrift steps
// either way, or false. Spaces in the code are ignored, apps show "123 456".
func totpMatch(secret []byte, code string, t time.Time) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	now := t.Unix() / totpPeriod
	for d := int64(-totpDrift); d <= totpDrift; d++ {
		step := now + d
		if hmac.Equal([]byte(totpCode(secret, step)), []byte(code)) {
			return step, true
		}
	}
	return 0, false
}

// parseTOTPSecret parses a base32 secret, as shown to people and in otpauth URIs:
// case and spaces don't matter, padding is optional.
func parseTOTPSecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	s = strings.TrimRight(s, "=")
	buf, err := totpBase32.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("bad base32: %v", err)
	}
	if len(buf) < 10 || len(buf) > 64 {
		return nil, fmt.Errorf("secret must be 10 to 64 bytes")
	}
	return buf, nil
}

// totpURI returns the otpauth URI for an authenticator app to scan.
func totpURI(issuer, address string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(address)
	q := url.Values{}
	q.Set("secret", totpBase32.EncodeToString(secret))
	q.Set("issuer", issuer)
	return "otpauth://totp/" + label + "?" + q.Encode()
}

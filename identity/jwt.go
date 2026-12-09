package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mjl-/mox/mox-"
)

// AccessTokenLifetime is how long an access token is valid.
const AccessTokenLifetime = 15 * time.Minute

// Clocks of the app and mox may differ a little.
const clockLeeway = 30 * time.Second

// Audience is the "aud" of access tokens: they are for the mail protocols.
const Audience = "mail"

// ErrInvalidToken is returned for an access token that is malformed, badly
// signed, expired, for another audience or issuer, of an ended session, or for
// another account than the address it is used with.
var ErrInvalidToken = errors.New("invalid token")

// Claims are the contents of an access token.
type Claims struct {
	Issuer    string   `json:"iss"`
	Subject   string   `json:"sub"`   // Account name.
	Email     string   `json:"email"` // Address used at sign-in.
	SessionID string   `json:"sid"`
	ClientID  string   `json:"cid"`
	Audience  string   `json:"aud"`
	AMR       []string `json:"amr"`
	IssuedAt  int64    `json:"iat"`
	Expires   int64    `json:"exp"`

	// The account must set up a second factor before anything else: the token only
	// works at the factor endpoints, never on the mail protocols.
	Setup bool `json:"setup,omitempty"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

func issuer() string {
	return "mox:" + mox.Conf.Static.HostnameDomain.ASCII
}

var b64 = base64.RawURLEncoding

// signToken returns a JWT for the claims, signed with the current key.
func signToken(c Claims) (string, error) {
	k, ok := currentKey()
	if !ok {
		return "", errors.New("no signing key")
	}
	hbuf, err := json.Marshal(jwtHeader{"EdDSA", "JWT", k.kid})
	if err != nil {
		return "", fmt.Errorf("encoding token header: %v", err)
	}
	cbuf, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("encoding token claims: %v", err)
	}
	signed := b64.EncodeToString(hbuf) + "." + b64.EncodeToString(cbuf)
	sig := ed25519.Sign(k.private, []byte(signed))
	return signed + "." + b64.EncodeToString(sig), nil
}

// newAccessToken returns an access token for a session signed in with a
// password, valid from now.
func newAccessToken(accountName, email, sid, clientID string) (string, error) {
	return newAccessTokenAMR(accountName, email, sid, clientID, []string{"pwd"}, false)
}

// newAccessTokenAMR returns an access token for a session signed in with the
// methods in amr, valid from now. With setup, it only works to set up a second
// factor.
func newAccessTokenAMR(accountName, email, sid, clientID string, amr []string, setup bool) (string, error) {
	now := TimeNow()
	return signToken(Claims{
		Issuer:    issuer(),
		Subject:   accountName,
		Email:     email,
		SessionID: sid,
		ClientID:  clientID,
		Audience:  Audience,
		AMR:       amr,
		IssuedAt:  now.Unix(),
		Expires:   now.Add(AccessTokenLifetime).Unix(),
		Setup:     setup,
	})
}

// strictDecode decodes JSON, refusing unknown fields: we only accept what we sign.
func strictDecode(buf []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(buf))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("data after json")
	}
	return nil
}

// verifyToken checks the signature, issuer, audience and validity period of an
// access token, and returns its claims. It does not check the session.
func verifyToken(token string) (Claims, error) {
	t := strings.Split(token, ".")
	if len(t) != 3 {
		return Claims{}, fmt.Errorf("%w: not a jwt", ErrInvalidToken)
	}
	hbuf, err := b64.DecodeString(t[0])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: header: %v", ErrInvalidToken, err)
	}
	var h jwtHeader
	if err := strictDecode(hbuf, &h); err != nil {
		return Claims{}, fmt.Errorf("%w: header: %v", ErrInvalidToken, err)
	}
	if h.Alg != "EdDSA" || h.Typ != "JWT" {
		return Claims{}, fmt.Errorf("%w: unsupported algorithm or type", ErrInvalidToken)
	}
	sig, err := b64.DecodeString(t[2])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: signature: %v", ErrInvalidToken, err)
	}
	var key *signingKey
	for _, k := range validKeys() {
		if k.kid == h.Kid {
			key = &k
			break
		}
	}
	if key == nil {
		return Claims{}, fmt.Errorf("%w: unknown key", ErrInvalidToken)
	}
	if !ed25519.Verify(key.public, []byte(t[0]+"."+t[1]), sig) {
		return Claims{}, fmt.Errorf("%w: bad signature", ErrInvalidToken)
	}

	cbuf, err := b64.DecodeString(t[1])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: claims: %v", ErrInvalidToken, err)
	}
	var c Claims
	if err := strictDecode(cbuf, &c); err != nil {
		return Claims{}, fmt.Errorf("%w: claims: %v", ErrInvalidToken, err)
	}
	now := TimeNow()
	if c.Issuer != issuer() {
		return Claims{}, fmt.Errorf("%w: other issuer", ErrInvalidToken)
	} else if c.Audience != Audience {
		return Claims{}, fmt.Errorf("%w: other audience", ErrInvalidToken)
	} else if now.After(time.Unix(c.Expires, 0).Add(clockLeeway)) {
		return Claims{}, fmt.Errorf("%w: expired", ErrInvalidToken)
	} else if now.Before(time.Unix(c.IssuedAt, 0).Add(-clockLeeway)) {
		return Claims{}, fmt.Errorf("%w: issued in the future", ErrInvalidToken)
	} else if c.Subject == "" || c.SessionID == "" || c.ClientID == "" {
		return Claims{}, fmt.Errorf("%w: missing claims", ErrInvalidToken)
	}
	return c, nil
}

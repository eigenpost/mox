package mox

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// IdentityClientIDValid returns whether id can name an identity client: 1 to 64
// characters a-z, 0-9 and '-', so it is safe in config files, logs and tokens.
func IdentityClientIDValid(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// ParseWebOrigin parses a web origin of an identity client: https, a host and an
// optional port, nothing else. Plain http is accepted only for the host localhost,
// which browsers treat as secure for passkeys and which only the machine itself
// reaches, for trying an app during development. It returns the origin in
// canonical form, lower case.
func ParseWebOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && strings.EqualFold(u.Hostname(), "localhost")) {
		return "", errors.New("must be https://host or https://host:port")
	}
	if u.Host == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.HasSuffix(s, "?") || strings.HasSuffix(s, "#") {
		return "", errors.New("must be https://host or https://host:port")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return "", errors.New("bad port")
		}
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

// SecondFactorRequired returns whether the account must use a second factor: its
// domain (the account's Domain) has SecondFactor required, and the identity
// service, the only place to use one, is configured.
func (c *Config) SecondFactorRequired(accountName string) (required bool) {
	if c.Static.Identity == nil {
		return false
	}
	c.withDynamicLock(func() {
		acc, ok := c.Dynamic.Accounts[accountName]
		if !ok {
			return
		}
		dom, ok := c.Dynamic.Domains[acc.DNSDomain.Name()]
		required = ok && dom.SecondFactor == "required"
	})
	return
}

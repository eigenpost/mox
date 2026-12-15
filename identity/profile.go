package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mjl-/mox/admin"
	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
)

// A device profile sets up Apple's Mail and Calendar for one device in one install:
// the servers as the domain's client settings give them, the address, and an app
// password made for that device, so the person types nothing. It holds a password,
// so it is made only on request of a signed-in person, handed to their app once,
// and signed so the device shows whose it is.

// deviceProfile is what goes into a profile.
type deviceProfile struct {
	Address  string // The account address the person signed in with, the user name.
	FullName string
	// Description is what the device calls the account, the address when empty.
	Description string
	Password    string // The new app password.
	ID          int64  // The app password's id: each device's profile is its own.
	Mail        bool
	Calendar    bool
}

// profileServers are the public servers a device reaches for the domain.
type profileServers struct {
	Mail             admin.ClientConfig
	CalDAV           *url.URL // Nil without CalDAV over HTTPS.
	Principal        string   // Path of the account's CalDAV principal.
	CardDAV          *url.URL // Nil without CardDAV over HTTPS.
	CardDAVPrincipal string
	Host             dns.Domain
}

// servers finds where devices reach the account's domain: the client settings
// host and the public listener's ports, as autoconfig gives them, and CalDAV at
// the same host when a listener serves it over HTTPS.
func servers(addr smtp.Address, accountName string) (profileServers, error) {
	cc, err := admin.ClientConfigDomain(addr.Domain)
	if err != nil {
		return profileServers{}, err
	}
	s := profileServers{Mail: cc, Host: cc.IMAP.Host}
	// The public listener first, as ClientConfigDomain does for mail: another one, such
	// as a loopback listener for a webmail, can have a port devices don't reach, and a
	// device that can't reach its calendars refuses the whole profile.
	names := slices.Sorted(maps.Keys(mox.Conf.Static.Listeners))
	if _, ok := mox.Conf.Static.Listeners["public"]; ok {
		names = append([]string{"public"}, names...)
	}
	s.CalDAV, s.Principal = davServer(names, s.Host, accountName, "/dav/cal/", func(l config.Listener) config.WebService { return l.CalDAVHTTPS })
	s.CardDAV, s.CardDAVPrincipal = davServer(names, s.Host, accountName, "/dav/card/", func(l config.Listener) config.WebService { return l.CardDAVHTTPS })
	return s, nil
}

// davServer gives the first of the listeners, in order, that serves a DAV service over
// HTTPS: its URL on host, and the account's principal path there. Nil when none does.
func davServer(listeners []string, host dns.Domain, accountName, defPath string, service func(config.Listener) config.WebService) (*url.URL, string) {
	for _, name := range listeners {
		ws := service(mox.Conf.Static.Listeners[name])
		if !ws.Enabled {
			continue
		}
		path := ws.Path
		if path == "" {
			path = defPath
		}
		u := &url.URL{Scheme: "https", Host: host.ASCII, Path: path}
		if port := config.Port(ws.Port, 443); port != 443 {
			u.Host += ":" + strconv.Itoa(port)
		}
		return u, path + url.PathEscape(accountName) + "/"
	}
	return nil, ""
}

// signingCert returns the certificate chain and key a public listener serves for
// host, as a device connecting there would get them, or false when none matches:
// the profile then goes unsigned. Certificates from ACME come from its cache, so
// none is ever requested here.
func signingCert(ctx context.Context, log mlog.Log, host dns.Domain) ([][]byte, crypto.Signer, bool) {
	for _, name := range slices.Sorted(maps.Keys(mox.Conf.Static.Listeners)) {
		l := mox.Conf.Static.Listeners[name]
		if l.TLS == nil || !(l.IMAPS.Enabled || l.Submissions.Enabled) {
			continue
		}
		var cert *tls.Certificate
		if l.TLS.ACME != "" {
			acme, ok := mox.Conf.Static.ACME[l.TLS.ACME]
			if !ok || acme.Manager == nil {
				continue
			}
			c, err := acme.Manager.CachedCertificate(ctx, host)
			if err != nil {
				log.Errorx("reading acme certificate for signing a device profile", err, slog.String("host", host.ASCII))
				continue
			}
			cert = c
		} else if l.TLS.Config != nil {
			for i := range l.TLS.Config.Certificates {
				c := &l.TLS.Config.Certificates[i]
				if len(c.Certificate) == 0 {
					continue
				}
				leaf, err := x509.ParseCertificate(c.Certificate[0])
				if err == nil && leaf.VerifyHostname(host.ASCII) == nil {
					cert = c
					break
				}
			}
		}
		if cert == nil || len(cert.Certificate) == 0 {
			continue
		}
		key, ok := cert.PrivateKey.(crypto.Signer)
		if !ok {
			continue
		}
		return cert.Certificate, key, true
	}
	return nil, nil, false
}

// plist values, encoded as Apple's property list XML.
type plistDict []plistPair

type plistPair struct {
	Key   string
	Value any // string, int, bool, plistDict or []plistDict.
}

func (d plistDict) write(b *bytes.Buffer) {
	b.WriteString("<dict>\n")
	for _, p := range d {
		b.WriteString("<key>")
		xml.EscapeText(b, []byte(p.Key))
		b.WriteString("</key>\n")
		switch v := p.Value.(type) {
		case string:
			b.WriteString("<string>")
			xml.EscapeText(b, []byte(v))
			b.WriteString("</string>\n")
		case int:
			fmt.Fprintf(b, "<integer>%d</integer>\n", v)
		case bool:
			if v {
				b.WriteString("<true/>\n")
			} else {
				b.WriteString("<false/>\n")
			}
		case []plistDict:
			b.WriteString("<array>\n")
			for _, e := range v {
				e.write(b)
			}
			b.WriteString("</array>\n")
		default:
			panic(fmt.Sprintf("plist value of type %T", v))
		}
	}
	b.WriteString("</dict>\n")
}

// profileUUID derives the profile's UUIDs from the account and the app password,
// so the same device's profile installed again replaces itself, and another
// device's profile is its own.
func profileUUID(account string, id int64, part string) string {
	mac := hmac.New(sha256.New, []byte("eigenpost-device-profile"))
	fmt.Fprintf(mac, "%s\n%d\n%s", account, id, part)
	s := mac.Sum(nil)
	return fmt.Sprintf("%X-%X-%X-%X-%X", s[0:4], s[4:6], s[6:8], s[8:10], s[10:16])
}

// buildProfile returns the profile's property list.
func buildProfile(p deviceProfile, s profileServers, accountName string) ([]byte, error) {
	addr, err := smtp.ParseAddress(p.Address)
	if err != nil {
		return nil, fmt.Errorf("parsing address: %v", err)
	}
	labels := strings.Split(addr.Domain.ASCII, ".")
	slices.Reverse(labels)
	identifier := strings.Join(labels, ".") + ".eigenpost.device." + strconv.FormatInt(p.ID, 10)

	description := p.Description
	if description == "" {
		description = p.Address
	}

	var payloads []plistDict
	if p.Mail {
		m := s.Mail
		d := plistDict{
			{"EmailAccountDescription", description},
			{"EmailAccountType", "EmailTypeIMAP"},
			{"EmailAddress", p.Address},
			{"IncomingMailServerAuthentication", "EmailAuthPassword"},
			{"IncomingMailServerHostName", m.IMAP.Host.ASCII},
			{"IncomingMailServerPortNumber", m.IMAP.Port},
			{"IncomingMailServerUseSSL", m.IMAP.TLSMode == admin.TLSModeImmediate},
			{"IncomingMailServerUsername", p.Address},
			{"IncomingPassword", p.Password},
			{"OutgoingMailServerAuthentication", "EmailAuthPassword"},
			{"OutgoingMailServerHostName", m.Submission.Host.ASCII},
			{"OutgoingMailServerPortNumber", m.Submission.Port},
			{"OutgoingMailServerUseSSL", m.Submission.TLSMode == admin.TLSModeImmediate},
			{"OutgoingMailServerUsername", p.Address},
			{"OutgoingPassword", p.Password},
			{"OutgoingPasswordSameAsIncomingPassword", true},
			{"PayloadDisplayName", "Mail"},
			{"PayloadIdentifier", identifier + ".mail"},
			{"PayloadType", "com.apple.mail.managed"},
			{"PayloadUUID", profileUUID(accountName, p.ID, "mail")},
			{"PayloadVersion", 1},
		}
		if p.FullName != "" {
			d = append(d, plistPair{"EmailAccountName", p.FullName})
		}
		payloads = append(payloads, d)
	}
	if p.Calendar && s.CalDAV != nil {
		port := 443
		if ps := s.CalDAV.Port(); ps != "" {
			port, _ = strconv.Atoi(ps)
		}
		payloads = append(payloads, plistDict{
			{"CalDAVAccountDescription", description},
			{"CalDAVHostName", s.CalDAV.Hostname()},
			{"CalDAVPassword", p.Password},
			{"CalDAVPort", port},
			// A path, on the host and port above.
			{"CalDAVPrincipalURL", s.Principal},
			{"CalDAVUseSSL", true},
			{"CalDAVUsername", p.Address},
			{"PayloadDisplayName", "Calendar"},
			{"PayloadIdentifier", identifier + ".calendar"},
			{"PayloadType", "com.apple.caldav.account"},
			{"PayloadUUID", profileUUID(accountName, p.ID, "calendar")},
			{"PayloadVersion", 1},
		})
	}
	// Contacts go with the calendar: the same app password scope opens both.
	if p.Calendar && s.CardDAV != nil {
		port := 443
		if ps := s.CardDAV.Port(); ps != "" {
			port, _ = strconv.Atoi(ps)
		}
		payloads = append(payloads, plistDict{
			{"CardDAVAccountDescription", description},
			{"CardDAVHostName", s.CardDAV.Hostname()},
			{"CardDAVPassword", p.Password},
			{"CardDAVPort", port},
			{"CardDAVPrincipalURL", s.CardDAVPrincipal},
			{"CardDAVUseSSL", true},
			{"CardDAVUsername", p.Address},
			{"PayloadDisplayName", "Contacts"},
			{"PayloadIdentifier", identifier + ".contacts"},
			{"PayloadType", "com.apple.carddav.account"},
			{"PayloadUUID", profileUUID(accountName, p.ID, "contacts")},
			{"PayloadVersion", 1},
		})
	}
	if len(payloads) == 0 {
		return nil, fmt.Errorf("nothing to set up")
	}

	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	plistDict{
		{"PayloadContent", payloads},
		{"PayloadDisplayName", p.Address},
		{"PayloadIdentifier", identifier},
		{"PayloadOrganization", addr.Domain.ASCII},
		{"PayloadRemovalDisallowed", false},
		{"PayloadType", "Configuration"},
		{"PayloadUUID", profileUUID(accountName, p.ID, "profile")},
		{"PayloadVersion", 1},
	}.write(&b)
	b.WriteString("</plist>\n")
	return b.Bytes(), nil
}

// makeProfile builds the profile and signs it when a listener has a certificate
// for the mail host. signed is false for an unsigned profile.
func makeProfile(ctx context.Context, log mlog.Log, p deviceProfile, s profileServers, accountName string, now time.Time) (profile []byte, signed bool, rerr error) {
	plist, err := buildProfile(p, s, accountName)
	if err != nil {
		return nil, false, err
	}
	chain, key, ok := signingCert(ctx, log, s.Host)
	if !ok {
		return plist, false, nil
	}
	der, err := signCMS(plist, chain, key, now)
	if err != nil {
		return nil, false, fmt.Errorf("signing profile: %v", err)
	}
	return der, true, nil
}

// profileScope says what a profile for an app password of scope sets up.
func profileScope(scope store.AppPasswordScope) (mail, calendar bool) {
	switch scope {
	case store.AppPasswordMail:
		return true, false
	case store.AppPasswordCalendar:
		return false, true
	default:
		return true, true
	}
}

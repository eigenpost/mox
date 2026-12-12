package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/dkim"
	"github.com/mjl-/mox/message"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
)

// Codes mailed to an account's email factor, the person's recovery address
// outside this server. A code lives in memory: it is good for minutes and works
// once, and after a restart the person asks for another, as with the tokens in
// pending.go.

const (
	emailCodeLifetime = 10 * time.Minute
	emailCodeDigits   = 6

	// At most five codes an hour per account, and EmailCodeInterval apart: each is
	// a mail to an address outside the server, which must not become a way to flood it.
	emailCodesPerHour = 5
)

// EmailCodeInterval is the least time between two codes mailed for one account.
// Shortened by tests and by localserve's -shorttimers.
var EmailCodeInterval = time.Minute

// errTooManyCodes is returned when the account's sending limit is reached; Retry
// is how long until another code can be sent.
type errTooManyCodes struct{ Retry time.Duration }

func (e errTooManyCodes) Error() string {
	return fmt.Sprintf("too many codes, retry in %s", e.Retry)
}

type emailCode struct {
	hash    [sha256.Size]byte
	expires time.Time
}

var emailCodes = struct {
	sync.Mutex
	codes map[string]emailCode   // By purpose: the account name for a factor, "enroll:" and the token for a new one.
	sent  map[string][]time.Time // By account, within the last hour.
}{codes: map[string]emailCode{}, sent: map[string][]time.Time{}}

// queueAdd is replaced by tests, to read the code from the message.
var queueAdd = queue.Add

// emailCodeHash binds a code to what it is for, so a code made for one purpose
// never matches another.
func emailCodeHash(key, code string) [sha256.Size]byte {
	return sha256.Sum256([]byte(key + "\x00" + strings.TrimSpace(code)))
}

// newEmailCode returns six random digits.
func newEmailCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("reading random bytes: %v", err)
	}
	return fmt.Sprintf("%0*d", emailCodeDigits, n.Int64()), nil
}

// emailCodeSend makes a code for key, replacing an earlier one, and mails it to
// address. accountName counts against the sending limits; accountAddress names
// the account in the message.
func emailCodeSend(ctx context.Context, log mlog.Log, accountName, accountAddress, key, address string) error {
	code, err := newEmailCode()
	if err != nil {
		return err
	}
	now := TimeNow()

	emailCodes.Lock()
	var recent []time.Time
	for _, t := range emailCodes.sent[accountName] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if n := len(recent); n > 0 && now.Sub(recent[n-1]) < EmailCodeInterval {
		emailCodes.Unlock()
		return errTooManyCodes{recent[n-1].Add(EmailCodeInterval).Sub(now)}
	} else if n >= emailCodesPerHour {
		emailCodes.Unlock()
		return errTooManyCodes{recent[0].Add(time.Hour).Sub(now)}
	}
	emailCodes.sent[accountName] = append(recent, now)
	prev, hadPrev := emailCodes.codes[key]
	emailCodes.codes[key] = emailCode{emailCodeHash(key, code), now.Add(emailCodeLifetime)}
	emailCodes.Unlock()

	if err := mailCode(ctx, log, accountAddress, address, code); err != nil {
		// Not sent: neither the code nor the send counts, so the person can try again.
		emailCodes.Lock()
		if l := emailCodes.sent[accountName]; len(l) > 0 && l[len(l)-1].Equal(now) {
			emailCodes.sent[accountName] = l[:len(l)-1]
		}
		if hadPrev {
			emailCodes.codes[key] = prev
		} else {
			delete(emailCodes.codes, key)
		}
		emailCodes.Unlock()
		return err
	}
	log.Info("email code sent", slog.String("account", accountName))
	return nil
}

// emailCodeCheck reports whether code is the one last sent for key and still
// good. A right code is used up.
func emailCodeCheck(key, code string) bool {
	emailCodes.Lock()
	defer emailCodes.Unlock()
	c, ok := emailCodes.codes[key]
	if !ok {
		return false
	}
	if TimeNow().After(c.expires) {
		delete(emailCodes.codes, key)
		return false
	}
	h := emailCodeHash(key, code)
	if subtle.ConstantTimeCompare(h[:], c.hash[:]) != 1 {
		return false
	}
	delete(emailCodes.codes, key)
	return true
}

// emailFactor returns the account's email factor.
func emailFactor(ctx context.Context, accountName string) (store.Factor, bool, error) {
	factors, err := store.Factors(ctx, accountName)
	if err != nil {
		return store.Factor{}, false, err
	}
	for _, f := range factors {
		if f.Type == store.FactorEmail {
			return f, true, nil
		}
	}
	return store.Factor{}, false, nil
}

// ownAddress reports whether address is one of the account's own addresses, which
// can't take its codes: someone in the mailbox would read them.
func ownAddress(accountName string, address smtp.Address) bool {
	conf, ok := mox.Conf.Account(accountName)
	if !ok {
		return true
	}
	for dest := range conf.Destinations {
		if a, err := smtp.ParseAddress(dest); err == nil && strings.EqualFold(a.String(), address.String()) {
			return true
		}
	}
	name, _, _, _, err := mox.LookupAddress(address.Localpart, address.Domain, false, false, false)
	return err == nil && name == accountName
}

// maskAddress shows the first character of an address's local part and its
// domain, as a***@example.org: enough for the person to recognise it, not enough
// to learn it from a screen.
func maskAddress(address string) string {
	lp, dom, ok := strings.Cut(address, "@")
	if !ok || lp == "" {
		return "***"
	}
	r := []rune(lp)
	return string(r[0]) + "***@" + dom
}

// mailCode queues a message with the code to address, from noreply at the
// server's host name like the alerts, signed with DKIM when the host name is one
// of the configured domains. Plain text in English: accounts have no language.
func mailCode(ctx context.Context, log mlog.Log, accountAddress, address, code string) error {
	from := smtp.NewAddress("noreply", mox.Conf.Static.HostnameDomain)
	rcpt, err := smtp.ParseAddress(address)
	if err != nil {
		return fmt.Errorf("parsing recipient address: %v", err)
	}
	smtputf8 := rcpt.Localpart.IsInternational()
	subject := "Your code: " + code
	messageID := mox.MessageIDGen(smtputf8)

	var b strings.Builder
	b.WriteString("Your code for " + accountAddress + ":\n\n")
	b.WriteString("    " + code + "\n\n")
	b.WriteString("It works once, for 10 minutes.\n\n")
	b.WriteString("If you did not ask for it, someone who knows your password is signing in: change your password.\n")
	body := strings.ReplaceAll(b.String(), "\n", "\r\n")

	var h strings.Builder
	h.WriteString("From: \"Eigenpost\" <" + from.String() + ">\r\n")
	h.WriteString("To: <" + rcpt.String() + ">\r\n")
	h.WriteString("Subject: " + subject + "\r\n")
	h.WriteString("Date: " + time.Now().Format(message.RFC5322Z) + "\r\n")
	h.WriteString("Message-ID: <" + messageID + ">\r\n")
	h.WriteString("MIME-Version: 1.0\r\n")
	h.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	h.WriteString("Content-Transfer-Encoding: 7bit\r\n")
	h.WriteString("Auto-Submitted: auto-generated\r\n")
	h.WriteString("\r\n")
	msg := []byte(h.String() + body)

	var prefix string
	if dc, ok := mox.Conf.Domain(mox.Conf.Static.HostnameDomain); ok && len(dc.DKIM.Sign) > 0 {
		prefix, err = dkimSign(ctx, log, from, dc.DKIM, smtputf8, msg)
		if err != nil {
			return err
		}
	}

	f, err := store.CreateMessageTemp(log, "emailcode")
	if err != nil {
		return fmt.Errorf("creating temporary message file: %v", err)
	}
	defer store.CloseRemoveTempFile(log, f, "email code message")
	if _, err := f.Write(msg); err != nil {
		return fmt.Errorf("writing message: %v", err)
	}
	qm := queue.MakeMsg(from.Path(), rcpt.Path(), false, smtputf8, int64(len(prefix)+len(msg)), messageID, []byte(prefix), nil, time.Now(), subject)
	// A code is useless after its lifetime: don't keep trying for days.
	qm.MaxAttempts = 3
	if err := queueAdd(ctx, log, mox.Conf.Static.Postmaster.Account, f, qm); err != nil {
		return fmt.Errorf("queueing message: %v", err)
	}
	return nil
}

func dkimSign(ctx context.Context, log mlog.Log, from smtp.Address, conf config.DKIM, smtputf8 bool, msg []byte) (string, error) {
	h, err := dkim.Sign(ctx, log.Logger, from.Localpart, from.Domain, mox.DKIMSelectors(conf), smtputf8, bytes.NewReader(msg))
	if err != nil {
		return "", fmt.Errorf("dkim-signing message: %v", err)
	}
	return h, nil
}

// emailCodeRetry is how long a person must wait after err, or zero.
func emailCodeRetry(err error) (time.Duration, bool) {
	var tm errTooManyCodes
	if errors.As(err, &tm) {
		return tm.Retry, true
	}
	return 0, false
}

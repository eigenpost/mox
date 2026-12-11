package store

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/message"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/smtp"
)

// AlertMessage is a security notice for the person of an account: what
// happened, when, from which address and device.
type AlertMessage struct {
	Subject string
	What    string
	When    time.Time // Now if zero.
	Address string    // Client address, if known.
	Device  string    // User agent or app name, if known.
}

// AccountAddress returns an address of the account to name it by, preferring an
// address in the account's own domain, then the shortest. Empty if it has none.
func AccountAddress(conf config.Account) string {
	var l []string
	for k := range conf.Destinations {
		if lp, _, ok := strings.Cut(k, "@"); ok && lp != "" {
			l = append(l, k)
		}
	}
	// Shortest first: usually the main address, not an alias like name2@.
	sort.Slice(l, func(i, j int) bool {
		if len(l[i]) != len(l[j]) {
			return len(l[i]) < len(l[j])
		}
		return l[i] < l[j]
	})
	for _, a := range l {
		if strings.HasSuffix(a, "@"+conf.DNSDomain.Name()) {
			return a
		}
	}
	if len(l) > 0 {
		return l[0]
	}
	return ""
}

// Alert delivers a security notice into the Inbox of the account, from noreply at
// the server's host name, without going through SMTP. Only with the identity
// service configured: it is where the events come from. Failures are logged, the
// event itself has already happened.
//
// The text is English: accounts have no language setting.
func Alert(log mlog.Log, accountName string, a AlertMessage) {
	if mox.Conf.Static.Identity == nil {
		return
	}
	if err := alert(log, accountName, a); err != nil {
		log.Errorx("delivering security alert", err, slog.String("account", accountName), slog.String("subject", a.Subject))
	}
}

func alert(log mlog.Log, accountName string, a AlertMessage) error {
	conf, ok := mox.Conf.Account(accountName)
	if !ok {
		return fmt.Errorf("unknown account")
	}
	if a.When.IsZero() {
		a.When = time.Now()
	}
	// From an address nobody replies to, on the server's own host name, so it never
	// is a person's address on one of the server's domains.
	from := smtp.NewAddress("noreply", mox.Conf.Static.HostnameDomain).String()
	to := AccountAddress(conf)

	var b strings.Builder
	b.WriteString(a.What + "\n\n")
	b.WriteString("When: " + a.When.UTC().Format("Mon, 2 Jan 2006 15:04:05 MST") + "\n")
	if a.Address != "" {
		b.WriteString("Address: " + a.Address + "\n")
	}
	if a.Device != "" {
		b.WriteString("Device: " + a.Device + "\n")
	}
	b.WriteString("\nIf this was not you, change your password and check your second factors and app passwords, or ask your administrator for help.\n")
	body := strings.ReplaceAll(b.String(), "\n", "\r\n")

	var h strings.Builder
	h.WriteString("From: \"Eigenpost\" <" + from + ">\r\n")
	if to != "" {
		h.WriteString("To: <" + to + ">\r\n")
	}
	h.WriteString("Subject: " + a.Subject + "\r\n")
	h.WriteString("Date: " + a.When.Format(message.RFC5322Z) + "\r\n")
	h.WriteString("Message-ID: <" + mox.MessageIDGen(false) + ">\r\n")
	h.WriteString("MIME-Version: 1.0\r\n")
	h.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	h.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	h.WriteString("Auto-Submitted: auto-generated\r\n")
	h.WriteString("\r\n")
	msg := h.String() + body

	acc, err := OpenAccount(log, accountName, false)
	if err != nil {
		return fmt.Errorf("opening account: %v", err)
	}
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account after alert")
	}()

	f, err := CreateMessageTemp(log, "alert")
	if err != nil {
		return fmt.Errorf("creating temporary message file: %v", err)
	}
	defer CloseRemoveTempFile(log, f, "alert message")
	n, err := f.WriteString(msg)
	if err != nil {
		return fmt.Errorf("writing message: %v", err)
	}
	m := Message{
		Received:  time.Now(),
		Size:      int64(n),
		MsgPrefix: []byte{},
	}
	acc.WithWLock(func() {
		err = acc.DeliverMailbox(log, "Inbox", &m, f)
	})
	if err != nil {
		return fmt.Errorf("delivering: %v", err)
	}
	log.Info("security alert delivered", slog.String("account", accountName), slog.String("subject", a.Subject))
	return nil
}

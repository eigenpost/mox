package store

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/mjl-/mox/config"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
)

// AlertMessage is a security notice for the person of an account: what
// happened, and from which address and device.
type AlertMessage struct {
	Kind    string            // Kind of system mail, such as "passwordChanged".
	Values  map[string]string // What the kind names, such as a factor's "name".
	Address string            // Client address, if known.
	Device  string            // User agent or app name, if known.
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

// AlertSend makes and sends an alert as system mail, in the person's language and
// brand. Set by the identity service, where system mail is made.
var AlertSend func(log mlog.Log, accountName string, a AlertMessage) error

// Alert tells the person of an account about a security event. Only with the
// identity service configured: it is where the events come from. Failures are
// logged, the event itself has already happened.
func Alert(log mlog.Log, accountName string, a AlertMessage) {
	if mox.Conf.Static.Identity == nil || AlertSend == nil {
		return
	}
	if err := AlertSend(log, accountName, a); err != nil {
		log.Errorx("sending security alert", err, slog.String("account", accountName), slog.String("kind", a.Kind))
	}
}

// DeliverAlert delivers msg, a whole message, into the Inbox of the account,
// without going through SMTP.
func DeliverAlert(log mlog.Log, accountName string, msg []byte) error {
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
	n, err := f.Write(msg)
	if err != nil {
		return fmt.Errorf("writing message: %v", err)
	}
	m := Message{
		Received:  time.Now(),
		Size:      int64(n),
		MsgPrefix: []byte{},
	}
	acc.WithWLock(func() {
		err = acc.DeliverMailbox(log, "Inbox", "", &m, f)
	})
	if err != nil {
		return fmt.Errorf("delivering: %v", err)
	}
	return nil
}

package identity

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"maps"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mjl-/mox/message"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
	"github.com/mjl-/mox/webauth"
)

// System mail is what the server sends people about their accounts: security
// alerts, email codes, and what the webmail asks for at POST
// /identity/system-mail (links to reset or choose a password, invitations, the
// test message). Every message is one template: subject, lead, an optional code,
// an optional button with its link written out, and a foot, as HTML and plain
// text. It is written in the person's language and in the look of the brand of
// their address, both handed over by the webmail ahead of time and kept in
// MailFile. The webmail renders the same kinds itself for other mail servers;
// testdata/system-mail-vectors.json, a copy of the webmail's, pins both.

// MailFile is the name of the file in the data directory holding the brand looks
// and languages the webmail handed over. It is included in backups; the webmail
// also writes them again when it starts.
const MailFile = "identity-mail.json"

//go:embed mailtext/*.json
var mailTextFiles embed.FS

// mailText holds the phrases by language, then by key (as the webmail's, without
// its "mail." prefix).
var mailText = func() map[string]map[string]string {
	l, err := mailTextFiles.ReadDir("mailtext")
	if err != nil {
		panic(err)
	}
	m := map[string]map[string]string{}
	for _, e := range l {
		buf, err := mailTextFiles.ReadFile(path.Join("mailtext", e.Name()))
		if err != nil {
			panic(err)
		}
		var phrases map[string]string
		if err := json.Unmarshal(buf, &phrases); err != nil {
			panic(fmt.Sprintf("%s: %v", e.Name(), err))
		}
		m[strings.TrimSuffix(e.Name(), ".json")] = phrases
	}
	return m
}()

// mailT returns the phrase for key in lang, else English, with its placeholders
// filled from values. A placeholder without a value is left as written.
func mailT(lang, key string, values map[string]string) string {
	s, ok := mailText[lang][key]
	if !ok {
		s, ok = mailText["en"][key]
	}
	if !ok {
		return key
	}
	for name, v := range values {
		s = strings.ReplaceAll(s, "{{"+name+"}}", v)
	}
	return s
}

// mailLanguage returns the first of the tags that is a language system mail is
// written in, ignoring case, else English.
func mailLanguage(tags ...string) string {
	for _, tag := range tags {
		for code := range mailText {
			if strings.EqualFold(code, strings.TrimSpace(tag)) {
				return code
			}
		}
	}
	return "en"
}

// mailKind is what a kind of system mail shows: its phrases, below key, and
// whether it has a button to values["link"] or values["code"]. Every phrase may
// use any of the values.
type mailKind struct {
	key          string
	button, code bool
}

var mailKinds = map[string]mailKind{
	// Asked for by the webmail.
	"reset":                  {key: "reset", button: true},
	"confirmRecovery":        {key: "confirmRecovery", button: true},
	"invitation":             {key: "invitation", button: true},
	"invitationAccepted":     {key: "invitationAccepted"},
	"setPassword":            {key: "setPassword", button: true},
	"test":                   {key: "test"},
	"verificationCode":       {key: "verificationCode", code: true},
	"resetNotice":            {key: "resetNotice"},
	"recoveryAddressChanged": {key: "securityNotice.recoveryAddressChanged"},
	"twoFactorOn":            {key: "securityNotice.twoFactorOn"},
	"twoFactorOff":           {key: "securityNotice.twoFactorOff"},
	"recoveryCodesCreated":   {key: "securityNotice.recoveryCodesCreated"},
	"newVersion":             {key: "newVersion", button: true},
	// Alerts of this server's own, and the webmail's too.
	"passwordChanged":    {key: "securityNotice.passwordChanged"},
	"newSignIn":          {key: "securityNotice.newSignIn"},
	"factorAdded":        {key: "securityNotice.factorAdded"},
	"factorRemoved":      {key: "securityNotice.factorRemoved"},
	"factorsReset":       {key: "securityNotice.factorsReset"},
	"appPasswordCreated": {key: "securityNotice.appPasswordCreated"},
}

// MailKinds returns the kinds of system mail, sorted.
func MailKinds() []string {
	return slices.Sorted(maps.Keys(mailKinds))
}

// MailLook is how a brand changes system mail. An empty field keeps the default.
// Language is the brand's language, for people who chose none.
type MailLook struct {
	Name string `json:"name,omitempty"`
	// Icon is the absolute https URL of the brand's square PNG app icon, shown
	// before the name. Linked, never attached: with images blocked the name stays.
	Icon           string `json:"icon,omitempty"`
	Language       string `json:"language,omitempty"`
	ButtonColour   string `json:"buttonColour,omitempty"`
	ButtonText     string `json:"buttonText,omitempty"`
	Radius         string `json:"radius,omitempty"`
	CardRadius     string `json:"cardRadius,omitempty"`
	LightPage      string `json:"lightPage,omitempty"`
	LightCard      string `json:"lightCard,omitempty"`
	LightBorder    string `json:"lightBorder,omitempty"`
	DarkPage       string `json:"darkPage,omitempty"`
	DarkCard       string `json:"darkCard,omitempty"`
	DarkBorder     string `json:"darkBorder,omitempty"`
	DarkText       string `json:"darkText,omitempty"`
	DarkLead       string `json:"darkLead,omitempty"`
	DarkMuted      string `json:"darkMuted,omitempty"`
	DarkCode       string `json:"darkCode,omitempty"`
	DarkButton     string `json:"darkButton,omitempty"`
	DarkButtonText string `json:"darkButtonText,omitempty"`
}

func (l MailLook) fields() []*string {
	return []*string{&l.Name, &l.Language, &l.ButtonColour, &l.ButtonText, &l.Radius, &l.CardRadius, &l.LightPage, &l.LightCard, &l.LightBorder, &l.DarkPage, &l.DarkCard, &l.DarkBorder, &l.DarkText, &l.DarkLead, &l.DarkMuted, &l.DarkCode, &l.DarkButton, &l.DarkButtonText}
}

// valid checks the lengths, and that an icon is an https URL: the template
// escapes every value for where it goes, and refuses a colour that isn't one.
func (l MailLook) valid() bool {
	for _, f := range l.fields() {
		if len(*f) > 100 {
			return false
		}
	}
	if l.Icon != "" {
		u, err := url.Parse(l.Icon)
		if err != nil || u.Scheme != "https" || u.Host == "" || len(l.Icon) > 300 {
			return false
		}
	}
	return true
}

func (l MailLook) withDefaults() MailLook {
	for _, f := range []struct {
		field    *string
		fallback string
	}{
		{&l.Name, "Mail"},
		{&l.ButtonColour, "#18181b"}, {&l.ButtonText, "#ffffff"},
		{&l.Radius, "8px"}, {&l.CardRadius, "12px"},
		{&l.LightPage, "#f4f4f5"}, {&l.LightCard, "#ffffff"}, {&l.LightBorder, "#e4e4e7"},
		{&l.DarkPage, "#09090b"}, {&l.DarkCard, "#18181b"}, {&l.DarkBorder, "#27272a"},
		{&l.DarkText, "#fafafa"}, {&l.DarkLead, "#d4d4d8"}, {&l.DarkMuted, "#a1a1aa"},
		{&l.DarkCode, "#27272a"}, {&l.DarkButton, "#fafafa"}, {&l.DarkButtonText, "#18181b"},
	} {
		if *f.field == "" {
			*f.field = f.fallback
		}
	}
	return l
}

// mailMessage is a message before it is rendered.
type mailMessage struct {
	Subject, Lead, Code, Button, URL, Foot string
	// Details are lines below the lead: the device and address of a sign-in.
	Details []string
	Lang    string
}

func newMailMessage(kind, lang string, values map[string]string) mailMessage {
	k := mailKinds[kind]
	part := func(p string) string { return mailT(lang, k.key+"."+p, values) }
	m := mailMessage{Subject: part("subject"), Lead: part("lead"), Foot: part("foot"), Lang: lang}
	if strings.HasPrefix(k.key, "securityNotice.") {
		m.Foot = mailT(lang, "securityNotice.foot", nil)
	}
	if k.button {
		m.Button, m.URL = part("button"), values["link"]
	}
	if k.code {
		m.Code = values["code"]
	}
	for _, d := range []string{"device", "ip"} {
		if values[d] != "" {
			m.Details = append(m.Details, mailT(lang, "details."+d, values))
		}
	}
	return m
}

func (m mailMessage) text() string {
	var b strings.Builder
	b.WriteString(m.Subject + "\n\n" + m.Lead + "\n\n")
	if len(m.Details) > 0 {
		b.WriteString(strings.Join(m.Details, "\n") + "\n\n")
	}
	if m.Code != "" {
		b.WriteString(mailT(m.Lang, "code", nil) + " " + m.Code + "\n\n")
	}
	if m.URL != "" {
		b.WriteString(mailT(m.Lang, "openLink", nil) + " " + m.URL + "\n\n")
	}
	b.WriteString(m.Foot + "\n")
	return b.String()
}

// The webmail's layout, with the details after the lead on its line, so a message
// without details renders as the webmail's does. Tables and inline styles,
// because mail apps strip most else. The link and the code read left to right
// even in a right-to-left message.
var mailLayout = template.Must(template.New("mail").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark">
<style>
:root{color-scheme:light dark;supported-color-schemes:light dark}
@media (prefers-color-scheme:dark){
.m-page{background:{{.DarkPage}}!important}
.m-card{background:{{.DarkCard}}!important;border-color:{{.DarkBorder}}!important}
.m-text{color:{{.DarkText}}!important}
.m-lead{color:{{.DarkLead}}!important}
.m-muted{color:{{.DarkMuted}}!important}
.m-code{background:{{.DarkCode}}!important;color:{{.DarkText}}!important}
.m-button{background:{{.DarkButton}}!important;color:{{.DarkButtonText}}!important}
}
</style></head>
<body class="m-page" style="margin:0;padding:0;background:{{.LightPage}}">
<table role="presentation" class="m-page" dir="{{.Dir}}" width="100%" cellpadding="0" cellspacing="0" style="background:{{.LightPage}}"><tr><td align="center" style="padding:32px 16px">
<table role="presentation" dir="{{.Dir}}" width="100%" cellpadding="0" cellspacing="0" style="max-width:480px;text-align:start;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#18181b">
<tr><td class="m-text" style="text-align:start;padding:0 4px 16px;font-size:14px;font-weight:600;color:#18181b">{{if .Icon}}<img src="{{.Icon}}" width="24" height="24" alt="" style="display:inline-block;vertical-align:middle;border:0;border-radius:6px">&#160;&#160;<span style="vertical-align:middle">{{.Brand}}</span>{{else}}{{.Brand}}{{end}}</td></tr>
<tr><td class="m-card" style="text-align:start;background:{{.LightCard}};border:1px solid {{.LightBorder}};border-radius:{{.CardRadius}};padding:32px">
<h1 class="m-text" style="margin:0 0 8px;font-size:20px;line-height:28px;font-weight:600;color:#18181b">{{.Subject}}</h1>
<p class="m-lead" style="margin:0;font-size:15px;line-height:24px;color:#3f3f46">{{.Lead}}</p>{{if .Details}}<p class="m-muted" style="margin:12px 0 0;font-size:13px;line-height:20px;color:#71717a">{{range $i, $d := .Details}}{{if $i}}<br>{{end}}<span dir="auto">{{$d}}</span>{{end}}</p>{{end}}
{{if .Code}}<p class="m-code" dir="ltr" style="margin:24px 0 0;padding:16px;background:#f4f4f5;color:#18181b;border-radius:{{.Radius}};text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:32px;line-height:40px;font-weight:600;letter-spacing:8px">{{.Code}}</p>{{end}}
{{if .URL}}<p style="margin:24px 0 0"><a class="m-button" href="{{.URL}}" style="display:inline-block;background:{{.ButtonColour}};color:{{.ButtonText}};text-decoration:none;font-size:15px;font-weight:600;line-height:20px;padding:12px 20px;border-radius:{{.Radius}}">{{.Button}}</a></p>
<p class="m-muted" style="margin:16px 0 0;font-size:12px;line-height:18px;color:#71717a;word-break:break-all">{{.OpenLink}} <span dir="ltr">{{.URL}}</span></p>{{end}}
</td></tr>
<tr><td class="m-muted" style="text-align:start;padding:16px 4px 0;font-size:13px;line-height:20px;color:#71717a">{{.Foot}}</td></tr>
</table></td></tr></table></body></html>
`))

func (m mailMessage) html(look MailLook) (string, error) {
	dir := "ltr"
	if m.Lang == "ar" {
		dir = "rtl"
	}
	data := struct {
		mailMessage
		MailLook
		Brand    string
		Dir      string
		OpenLink string
	}{m, look, look.Name, dir, mailT(m.Lang, "openLink", nil)}
	var b strings.Builder
	if err := mailLayout.Execute(&b, data); err != nil {
		return "", fmt.Errorf("rendering system mail: %v", err)
	}
	return b.String(), nil
}

// renderedMail is a message as its recipient reads it.
type renderedMail struct {
	Subject string `json:"subject"`
	Text    string `json:"text"`
	HTML    string `json:"html"`
}

// renderMail renders a message of kind in lang, a language system mail is written
// in, from values, in look with its defaults.
func renderMail(kind, lang string, values map[string]string, look MailLook) (renderedMail, error) {
	if _, ok := mailKinds[kind]; !ok {
		return renderedMail{}, fmt.Errorf("unknown kind of system mail %q", kind)
	}
	m := newMailMessage(kind, lang, values)
	html, err := m.html(look.withDefaults())
	if err != nil {
		return renderedMail{}, err
	}
	return renderedMail{m.Subject, m.text(), html}, nil
}

// mailSettings is what the webmail handed over, kept in MailFile.
type mailSettings struct {
	// From is the System emails address, for mail about an address whose domain has
	// no noreply here.
	From string `json:"from,omitempty"`
	// Default is the look of mail about an address without a brand.
	Default MailLook `json:"default"`
	// Looks are by person's address or domain, lower case.
	Looks map[string]MailLook `json:"looks,omitempty"`
	// Languages are by account name.
	Languages map[string]string `json:"languages,omitempty"`
}

var mailConf struct {
	sync.Mutex
	loaded bool
	s      mailSettings
}

// mailSettingsGet returns the settings, read from MailFile at first use.
func mailSettingsGet() (mailSettings, error) {
	mailConf.Lock()
	defer mailConf.Unlock()
	if !mailConf.loaded {
		var s mailSettings
		buf, err := os.ReadFile(mox.DataDirPath(MailFile))
		if err != nil && !os.IsNotExist(err) {
			return mailSettings{}, fmt.Errorf("reading %s: %v", MailFile, err)
		} else if err == nil {
			if err := json.Unmarshal(buf, &s); err != nil {
				return mailSettings{}, fmt.Errorf("parsing %s: %v", MailFile, err)
			}
		}
		mailConf.s, mailConf.loaded = s, true
	}
	return mailConf.s, nil
}

// mailSettingsChange applies fn to a copy of the settings and writes them.
func mailSettingsChange(fn func(s *mailSettings)) error {
	if _, err := mailSettingsGet(); err != nil {
		return err
	}
	mailConf.Lock()
	defer mailConf.Unlock()
	s := mailConf.s
	s.Looks = maps.Clone(s.Looks)
	s.Languages = maps.Clone(s.Languages)
	fn(&s)
	buf, err := json.Marshal(s)
	if err != nil {
		return err
	}
	p := mox.DataDirPath(MailFile)
	if err := os.WriteFile(p+".tmp", buf, 0o600); err != nil {
		return fmt.Errorf("writing %s: %v", MailFile, err)
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return fmt.Errorf("replacing %s: %v", MailFile, err)
	}
	mailConf.s = s
	return nil
}

// look returns the look of mail about address: its own, else its domain's, else
// the default, with defaults filled in.
func (s mailSettings) look(address string) MailLook {
	address = strings.ToLower(address)
	if l, ok := s.Looks[address]; ok {
		return l.withDefaults()
	}
	if _, domain, ok := strings.Cut(address, "@"); ok {
		if l, ok := s.Looks[domain]; ok {
			return l.withDefaults()
		}
	}
	return s.Default.withDefaults()
}

// accountOf returns the name of the account address belongs to, "" if none here.
func accountOf(address string) string {
	a, err := smtp.ParseAddress(address)
	if err != nil {
		return ""
	}
	name, _, _, _, err := mox.LookupAddress(a.Localpart, a.Domain, false, false, false)
	if err != nil {
		return ""
	}
	return name
}

// sender returns the address mail about address goes out from: the noreply of its
// domain when that is an address here, else the System emails address when it is
// one here, else noreply at the host name. With the account it belongs to,
// postmaster's for the last.
func (s mailSettings) sender(address string) (smtp.Address, string) {
	if a, err := smtp.ParseAddress(address); err == nil {
		noreply := smtp.NewAddress("noreply", a.Domain)
		if acc := accountOf(noreply.String()); acc != "" {
			return noreply, acc
		}
	}
	if a, err := smtp.ParseAddress(s.From); err == nil {
		if acc := accountOf(a.String()); acc != "" {
			return a, acc
		}
	}
	return smtp.NewAddress("noreply", mox.Conf.Static.HostnameDomain), mox.Conf.Static.Postmaster.Account
}

// mailSend is one message to make and send.
type mailSend struct {
	kind   string
	to     smtp.Address
	about  string // The address the message is about, which picks its look and sender.
	lang   string // "" for the person's, else the brand's.
	values map[string]string
	look   *MailLook    // nil for the brand's.
	from   smtp.Address // Zero for the sender of about.
	// inbox delivers into this account's Inbox without SMTP instead of queueing.
	inbox string
	// maxAttempts is the queue's, 0 for its default.
	maxAttempts int
}

// render renders the message in the language and look it goes out in.
func (r mailSend) render(s mailSettings) (renderedMail, MailLook, error) {
	look := s.look(r.about)
	if r.look != nil {
		look = r.look.withDefaults()
	}
	lang := mailLanguage(r.lang, s.Languages[accountOf(r.about)], look.Language)
	rm, err := renderMail(r.kind, lang, r.values, look)
	return rm, look, err
}

// send renders and sends the message. The account the mail goes out from is the
// queue's sender account.
func (r mailSend) send(ctx context.Context, log mlog.Log) error {
	s, err := mailSettingsGet()
	if err != nil {
		return err
	}
	rm, look, err := r.render(s)
	if err != nil {
		return err
	}
	from, fromAccount := s.sender(r.about)
	if !r.from.IsZero() {
		from, fromAccount = r.from, accountOf(r.from.String())
	}
	smtputf8 := from.Localpart.IsInternational() || r.to.Localpart.IsInternational()
	msg, messageID, err := composeMail(rm, look.Name, from, r.to, smtputf8)
	if err != nil {
		return err
	}
	if r.inbox != "" {
		return store.DeliverAlert(log, r.inbox, msg)
	}

	var prefix string
	if dc, ok := mox.Conf.Domain(from.Domain); ok && len(dc.DKIM.Sign) > 0 {
		if prefix, err = dkimSign(ctx, log, from, dc.DKIM, smtputf8, msg); err != nil {
			return err
		}
	}
	f, err := store.CreateMessageTemp(log, "systemmail")
	if err != nil {
		return fmt.Errorf("creating temporary message file: %v", err)
	}
	defer store.CloseRemoveTempFile(log, f, "system mail message")
	if _, err := f.Write(msg); err != nil {
		return fmt.Errorf("writing message: %v", err)
	}
	qm := queue.MakeMsg(from.Path(), r.to.Path(), false, smtputf8, int64(len(prefix)+len(msg)), messageID, []byte(prefix), nil, time.Now(), rm.Subject)
	qm.MaxAttempts = r.maxAttempts
	if err := queueAdd(ctx, log, fromAccount, f, qm); err != nil {
		return fmt.Errorf("queueing message: %v", err)
	}
	return nil
}

// composeMail makes the message: text and HTML as alternatives, from the brand's
// name at from.
func composeMail(rm renderedMail, name string, from, to smtp.Address, smtputf8 bool) (msg []byte, messageID string, rerr error) {
	var b bytes.Buffer
	xc := message.NewComposer(&b, 0, smtputf8)
	defer func() {
		x := recover()
		if x == nil {
			return
		}
		if err, ok := x.(error); ok && errors.Is(err, message.ErrCompose) {
			rerr = err
			return
		}
		panic(x)
	}()
	xc.HeaderAddrs("From", []message.NameAddress{{DisplayName: name, Address: from}})
	if !to.IsZero() {
		xc.HeaderAddrs("To", []message.NameAddress{{Address: to}})
	}
	xc.Subject(rm.Subject)
	messageID = mox.MessageIDGen(smtputf8)
	xc.Header("Message-ID", "<"+messageID+">")
	xc.Header("Date", time.Now().Format(message.RFC5322Z))
	xc.Header("Auto-Submitted", "auto-generated")
	xc.Header("MIME-Version", "1.0")
	mp := multipart.NewWriter(xc)
	xc.Header("Content-Type", fmt.Sprintf(`multipart/alternative; boundary="%s"`, mp.Boundary()))
	xc.Line()
	for _, p := range []struct{ subtype, body string }{{"plain", rm.Text}, {"html", rm.HTML}} {
		body, ct, cte := xc.TextPart(p.subtype, p.body)
		h := textproto.MIMEHeader{}
		h.Set("Content-Type", ct)
		h.Set("Content-Transfer-Encoding", cte)
		w, err := mp.CreatePart(h)
		xc.Checkf(err, "adding part")
		_, err = w.Write(body)
		xc.Checkf(err, "writing part")
	}
	xc.Checkf(mp.Close(), "closing multipart")
	xc.Flush()
	return b.Bytes(), messageID, nil
}

func init() {
	store.AlertSend = sendAlert
}

// sendAlert tells the person of an account about a.Kind: at their email factor,
// the address outside this server, when they have one, since someone inside the
// mailbox could delete a notice there; else into their Inbox.
func sendAlert(log mlog.Log, accountName string, a store.AlertMessage) error {
	conf, ok := mox.Conf.Account(accountName)
	if !ok {
		return fmt.Errorf("unknown account")
	}
	about := store.AccountAddress(conf)
	values := maps.Clone(a.Values)
	if values == nil {
		values = map[string]string{}
	}
	values["device"], values["ip"] = a.Device, a.Address
	r := mailSend{kind: a.Kind, about: about, values: values, inbox: accountName}
	ctx := context.Background()
	if f, ok, err := emailFactor(ctx, accountName); err != nil {
		return fmt.Errorf("looking up email factor: %v", err)
	} else if ok {
		if to, err := smtp.ParseAddress(f.Address); err == nil {
			r.to, r.inbox = to, ""
		}
	}
	if r.inbox != "" {
		if to, err := smtp.ParseAddress(about); err == nil {
			r.to = to
		}
	}
	if err := r.send(ctx, log); err != nil {
		return err
	}
	log.Info("security alert sent", slog.String("account", accountName), slog.String("kind", a.Kind))
	return nil
}

// systemMailJSON is the request of POST /identity/system-mail.
type systemMailJSON struct {
	Kind     string            `json:"kind"`
	To       string            `json:"to"`
	Account  string            `json:"account"`
	Language string            `json:"language"`
	Values   map[string]string `json:"values"`
	Look     *MailLook         `json:"look"`
	From     string            `json:"from"`
	Preview  bool              `json:"preview"`
}

// readJSON reads a JSON body of at most max bytes into v.
func readJSON(w http.ResponseWriter, r *http.Request, max int64, v any) bool {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, max)).Decode(v) == nil
}

// systemMail renders a message the webmail asks for, and sends it or, for a
// preview, returns it.
func (h handler) systemMail(log mlog.Log, w http.ResponseWriter, r *http.Request) {
	if !h.appAuth(log, w, r) {
		return
	}
	var req systemMailJSON
	if !readJSON(w, r, 64*1024, &req) {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if _, ok := mailKinds[req.Kind]; !ok {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "kind")
		return
	}
	if len(req.Values) > 10 {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "values")
		return
	}
	for _, v := range req.Values {
		if len(v) > 2000 {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "values")
			return
		}
	}
	if link, ok := req.Values["link"]; ok {
		// It becomes the button's target.
		if u, err := url.Parse(link); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "link")
			return
		}
	}
	if req.Look != nil && !req.Look.valid() {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "look")
		return
	}
	send := mailSend{kind: req.Kind, about: req.Account, lang: req.Language, values: req.Values, look: req.Look}

	if req.Preview {
		s, err := mailSettingsGet()
		if err != nil {
			log.Errorx("reading system mail settings", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return
		}
		rm, _, err := send.render(s)
		if err != nil {
			log.Errorx("rendering system mail", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return
		}
		writeJSON(log, w, http.StatusOK, rm)
		return
	}

	to, err := smtp.ParseAddress(strings.TrimSpace(req.To))
	if err != nil {
		writeError(log, w, http.StatusBadRequest, "invalid_address", "to")
		return
	}
	send.to = to
	if req.From != "" {
		// Only an address here: the server signs for its own domains only.
		from, err := smtp.ParseAddress(strings.TrimSpace(req.From))
		if err != nil || accountOf(from.String()) == "" {
			writeError(log, w, http.StatusBadRequest, "invalid_address", "from")
			return
		}
		send.from = from
	}
	if err := send.send(r.Context(), log); err != nil {
		log.Errorx("sending system mail", err, slog.String("kind", req.Kind))
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	log.Info("system mail sent", slog.String("kind", req.Kind))
	w.WriteHeader(http.StatusNoContent)
}

// mailLooksJSON is the request of POST /identity/system-mail/looks: every look,
// replacing those before.
type mailLooksJSON struct {
	From    string              `json:"from"`
	Default MailLook            `json:"default"`
	Looks   map[string]MailLook `json:"looks"`
}

func (h handler) mailLooks(log mlog.Log, w http.ResponseWriter, r *http.Request) {
	if !h.appAuth(log, w, r) {
		return
	}
	var req mailLooksJSON
	if !readJSON(w, r, 4<<20, &req) || len(req.From) > 254 {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if !req.Default.valid() {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "look")
		return
	}
	looks := map[string]MailLook{}
	for k, l := range req.Looks {
		if len(k) > 254 {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		if !l.valid() {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "look")
			return
		}
		looks[strings.ToLower(k)] = l
	}
	err := mailSettingsChange(func(s *mailSettings) {
		s.From, s.Default, s.Looks = req.From, req.Default, looks
	})
	if err != nil {
		log.Errorx("storing system mail looks", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// mailLanguagesJSON is the request of POST /identity/system-mail/languages: the
// language of the person with each address, "" for none. Others stay as they were.
type mailLanguagesJSON struct {
	Languages map[string]string `json:"languages"`
}

func (h handler) mailLanguages(log mlog.Log, w http.ResponseWriter, r *http.Request) {
	if !h.appAuth(log, w, r) {
		return
	}
	var req mailLanguagesJSON
	if !readJSON(w, r, 4<<20, &req) {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	byAccount := map[string]string{}
	for address, lang := range req.Languages {
		if len(lang) > 35 {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		// An address not here, such as a mailbox removed since, has no account to
		// keep a language for.
		if acc := accountOf(address); acc != "" {
			byAccount[acc] = lang
		}
	}
	err := mailSettingsChange(func(s *mailSettings) {
		if s.Languages == nil {
			s.Languages = map[string]string{}
		}
		for acc, lang := range byAccount {
			if lang == "" {
				delete(s.Languages, acc)
			} else {
				s.Languages[acc] = lang
			}
		}
	})
	if err != nil {
		log.Errorx("storing system mail languages", err)
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// appAuth checks the app's client authentication for a request on behalf of the
// app itself, not a person.
func (h handler) appAuth(log mlog.Log, w http.ResponseWriter, r *http.Request) bool {
	peer := webauth.RemoteIP(log, h.forwarded, r)
	if peer == nil {
		http.Error(w, "500 - internal server error - cannot find remote ip", http.StatusInternalServerError)
		return false
	}
	_, ok := h.clientAuth(log, w, r, peer)
	return ok
}

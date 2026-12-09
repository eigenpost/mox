// Package caldavsrv serves an account's calendars over CalDAV (RFC 4791), with
// sync-collection (RFC 6578), so calendar apps on phones and desktops keep them
// in sync. Calendars are stored in the account database, see store.Calendar.
//
// Clients sign in with HTTP basic authentication, with an email address of the
// account and its password, like the webapi. URLs are:
//
//	<path>                                    root
//	<path><account>/                          the account's principal
//	<path><account>/calendars/                its calendar home
//	<path><account>/calendars/<cal>/          a calendar
//	<path><account>/calendars/<cal>/<obj>.ics an event
package caldavsrv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-webdav"
	"github.com/emersion/go-webdav/caldav"
	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/identity"
	"github.com/mjl-/mox/metrics"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
	"github.com/mjl-/mox/webauth"
)

var pkglog = mlog.New("caldav", nil)

// NewServer returns a handler for CalDAV requests below path, which ends with
// a slash. With forwarded, X-Forwarded-* headers give the client's address for
// rate limiting failed sign-ins. Without, X-Forwarded-For is only believed from
// a trusted proxy, see config.Static.TrustedProxies.
func NewServer(path string, forwarded bool) http.Handler {
	return server{path: path, forwarded: forwarded}
}

type server struct {
	path      string
	forwarded bool
}

// WellKnownHandler redirects /.well-known/caldav (RFC 6764) to the CalDAV root
// at path, where clients find their principal after signing in.
func WellKnownHandler(path string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 308 keeps the method: clients send PROPFIND here, which a 301 may turn into a GET.
		http.Redirect(w, r, path, http.StatusPermanentRedirect)
	})
}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	log := pkglog.WithContext(ctx)

	email, password, ok := r.BasicAuth()
	// Apps signed in through the identity service send an access token instead.
	var token string
	if !ok && identity.Enabled() {
		if scheme, t, found := strings.Cut(r.Header.Get("Authorization"), " "); found && strings.EqualFold(scheme, "Bearer") && t != "" {
			token, ok = strings.TrimSpace(t), true
		}
	}
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="caldav"`)
		http.Error(w, "401 - unauthorized - use http basic auth with email address as username", http.StatusUnauthorized)
		return
	}
	if token == "" {
		log = log.With(slog.String("username", email))
	}

	t0 := time.Now()
	remoteIP := webauth.RemoteIP(log, s.forwarded, r)
	if remoteIP == nil {
		log.Debug("cannot find remote ip for rate limiter")
		http.Error(w, "500 - internal server error - cannot find remote ip", http.StatusInternalServerError)
		return
	}
	// A trusted proxy, such as a webmail, tells us which client it makes the request
	// for. Without the header, the request is the proxy's own.
	var proxied bool
	if !s.forwarded && mox.TrustedProxy(remoteIP) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			ip := net.ParseIP(strings.TrimSpace(strings.Split(xff, ",")[0]))
			if ip == nil {
				log.Debug("bad x-forwarded-for from trusted proxy", slog.String("xforwardedfor", xff))
				http.Error(w, "400 - bad request - bad x-forwarded-for header", http.StatusBadRequest)
				return
			}
			remoteIP, proxied = ip, true
		}
	}
	// A client address passed on by a proxy is never exempt from limits.
	canAdd, add := mox.LimiterFailedAuth.CanAdd, mox.LimiterFailedAuth.Add
	if proxied {
		canAdd, add = mox.LimiterFailedAuth.CanAddProxied, mox.LimiterFailedAuth.AddProxied
	}
	if !canAdd(remoteIP, t0, 1) {
		metrics.AuthenticationRatelimitedInc("caldav")
		log.Debug("refusing connection due to many auth failures", slog.Any("remoteip", remoteIP))
		http.Error(w, "429 - too many auth attempts", http.StatusTooManyRequests)
		return
	}

	la := loginAttempt(r)
	la.LoginAddress = email
	if proxied {
		la.RemoteIP = remoteIP.String()
	}
	defer func() {
		store.LoginAttemptAdd(context.Background(), log, la)
	}()

	if token != "" {
		la.AuthMech = "bearer"
		acc, tok, err := identity.OpenAccount(ctx, log, "", token)
		la.LoginAddress = tok.Email
		la.AccountName = tok.Subject
		if tok.ClientName != "" {
			la.UserAgent = tok.ClientName
		}
		if err == nil {
			conf, _ := acc.Conf()
			if err = store.LoginRefused(conf); err != nil {
				la.Result = store.LoginRefusedResult(err)
				xerr := acc.Close()
				log.Check(xerr, "closing account")
			}
		} else if errors.Is(err, identity.ErrInvalidToken) {
			la.Result = store.AuthBadCredentials
		}
		if err != nil {
			add(remoteIP, t0, 1)
			if la.Result != store.AuthError {
				log.Infox("caldav sign-in with token refused", err)
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				http.Error(w, "401 - unauthorized - invalid token", http.StatusUnauthorized)
				return
			}
			log.Errorx("verifying token", err)
			http.Error(w, "500 - internal server error - verifying token", http.StatusInternalServerError)
			return
		}
		s.serveAccount(w, r, log, acc, &la, remoteIP, t0)
		return
	}

	var acc *store.Account
	var accName string
	var err error
	if store.IsAppPassword(password) {
		la.AuthMech = "basic"
		var ap store.AppPasswordInfo
		acc, accName, ap, err = store.OpenEmailAppPassword(ctx, log, email, password, store.AppPasswordCalendar, remoteIP.String())
		if err == nil {
			la.UserAgent = ap.Name
			conf, _ := acc.Conf()
			if err = store.LoginRefused(conf); err != nil {
				xerr := acc.Close()
				log.Check(xerr, "closing account")
			}
		}
	} else {
		acc, accName, err = store.OpenEmailAuth(log, email, password, true)
		if err == nil {
			// Calendar apps then ask for another password: an app password works.
			if err = store.PasswordLoginRefused(acc.Name); err != nil {
				xerr := acc.Close()
				log.Check(xerr, "closing account")
			}
		}
	}
	la.AccountName = accName
	if err != nil {
		add(remoteIP, t0, 1)
		if errors.Is(err, mox.ErrDomainNotFound) || errors.Is(err, mox.ErrAddressNotFound) || errors.Is(err, store.ErrUnknownCredentials) || errors.Is(err, store.ErrLoginDisabled) || errors.Is(err, store.ErrFactorRequired) {
			la.Result = store.AuthBadCredentials
			msg := "use http basic auth with email address as username"
			if errors.Is(err, store.ErrLoginDisabled) {
				la.Result = store.LoginRefusedResult(err)
				msg = "login is disabled for this account"
			} else if errors.Is(err, store.ErrFactorRequired) {
				la.Result = store.AuthFactorRequired
				msg = "second factor required, use an app password"
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="caldav"`)
			http.Error(w, "401 - unauthorized - "+msg, http.StatusUnauthorized)
			return
		}
		log.Errorx("verifying credentials", err)
		http.Error(w, "500 - internal server error - verifying credentials", http.StatusInternalServerError)
		return
	}
	s.serveAccount(w, r, log, acc, &la, remoteIP, t0)
}

// serveAccount serves a request signed in to acc, and closes acc.
func (s server) serveAccount(w http.ResponseWriter, r *http.Request, log mlog.Log, acc *store.Account, la *store.LoginAttempt, remoteIP net.IP, t0 time.Time) {
	defer func() {
		err := acc.Close()
		log.Check(err, "closing account")
	}()
	la.AccountName = acc.Name
	la.Result = store.AuthSuccess
	mox.LimiterFailedAuth.Reset(remoteIP, t0)

	b := &backend{acc: acc, log: log, principal: s.path + url.PathEscape(acc.Name) + "/"}

	// Only the root and the signed-in account's own resources exist for this
	// client.
	p := r.URL.Path
	if p != s.path && p != strings.TrimSuffix(s.path, "/") && !strings.HasPrefix(p, b.principal) && p != strings.TrimSuffix(b.principal, "/") {
		http.Error(w, "404 - not found", http.StatusNotFound)
		return
	}

	h := caldav.Handler{Backend: b, Prefix: strings.TrimSuffix(s.path, "/")}
	h.ServeHTTP(w, r)
}

func loginAttempt(r *http.Request) store.LoginAttempt {
	remoteIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	if remoteIP == "" {
		remoteIP = r.RemoteAddr
	}
	return store.LoginAttempt{
		RemoteIP:  remoteIP,
		TLS:       store.LoginAttemptTLS(r.TLS),
		Protocol:  "caldav",
		AuthMech:  "httpbasic",
		UserAgent: r.UserAgent(),
		Result:    store.AuthError, // Replaced by caller.
	}
}

// backend implements go-webdav's caldav.Backend, with its optional sync,
// update and delete interfaces, on one signed-in account.
type backend struct {
	acc       *store.Account
	log       mlog.Log
	principal string
}

var (
	_ caldav.Backend         = (*backend)(nil)
	_ caldav.SyncBackend     = (*backend)(nil)
	_ caldav.CalendarUpdater = (*backend)(nil)
	_ caldav.CalendarDeleter = (*backend)(nil)
)

func (b *backend) home() string {
	return b.principal + "calendars/"
}

func notFound(err error) error {
	return webdav.NewHTTPError(http.StatusNotFound, err)
}

// splitPath returns the calendar and object names in a path below the home.
// The object name is empty for a calendar path.
func (b *backend) splitPath(p string) (cal, obj string, err error) {
	rest, ok := strings.CutPrefix(p, b.home())
	if !ok {
		return "", "", notFound(fmt.Errorf("path %q not below calendar home", p))
	}
	parts := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	if len(parts) > 2 || parts[0] == "" {
		return "", "", notFound(fmt.Errorf("bad path %q", p))
	}
	cal, err = url.PathUnescape(parts[0])
	if err != nil {
		return "", "", notFound(err)
	}
	if len(parts) == 2 {
		obj, err = url.PathUnescape(parts[1])
		if err != nil {
			return "", "", notFound(err)
		}
	}
	return cal, obj, nil
}

// syncToken is a calendar's sync token for a modseq. RFC 6578 asks for a URI.
func syncToken(modseq int64) string {
	return "urn:x-mox:caldav:sync:" + strconv.FormatInt(modseq, 10)
}

func parseSyncToken(token string) (int64, error) {
	if token == "" {
		return 0, nil
	}
	s, ok := strings.CutPrefix(token, "urn:x-mox:caldav:sync:")
	if !ok {
		return 0, caldav.ErrInvalidSyncToken
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, caldav.ErrInvalidSyncToken
	}
	return n, nil
}

func (b *backend) calendar(c store.Calendar) caldav.Calendar {
	name := c.DisplayName
	if name == "" {
		name = c.Href
	}
	return caldav.Calendar{
		Path:                  b.home() + url.PathEscape(c.Href) + "/",
		Name:                  name,
		Description:           c.Description,
		Color:                 c.Color,
		Order:                 c.Order,
		MaxResourceSize:       store.CalendarMaxObjectSize,
		SupportedComponentSet: []string{ical.CompEvent},
		SyncToken:             syncToken(c.ModSeq),
	}
}

func (b *backend) object(calPath string, o store.CalendarObject) (caldav.CalendarObject, error) {
	data, err := ical.NewDecoder(strings.NewReader(o.Data)).Decode()
	if err != nil {
		return caldav.CalendarObject{}, fmt.Errorf("parsing stored calendar object %s: %v", o.Href, err)
	}
	return caldav.CalendarObject{
		Path:          calPath + url.PathEscape(o.Href),
		ModTime:       o.Modified,
		ContentLength: int64(len(o.Data)),
		ETag:          o.ETag,
		Data:          data,
	}, nil
}

func (b *backend) CurrentUserPrincipal(ctx context.Context) (string, error) {
	return b.principal, nil
}

func (b *backend) CalendarHomeSetPath(ctx context.Context) (string, error) {
	return b.home(), nil
}

// DefaultCalendarHref and DefaultCalendarName name the calendar an account gets when it has
// none: a client finding no calendar has nowhere to put an event, and some don't offer to make one.
const (
	DefaultCalendarHref = "default"
	DefaultCalendarName = "Calendar"
)

func (b *backend) ListCalendars(ctx context.Context) (l []caldav.Calendar, rerr error) {
	var cals []store.Calendar
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) (err error) {
		cals, err = store.CalendarList(tx)
		return err
	})
	if rerr == nil && len(cals) == 0 {
		// Listing is frequent, so the write is taken only when there is nothing yet; the
		// list is read again inside it, as another client may have made one meanwhile.
		rerr = b.acc.DB.Write(ctx, func(tx *bstore.Tx) (err error) {
			if cals, err = store.CalendarList(tx); err != nil || len(cals) > 0 {
				return err
			}
			c := store.Calendar{Href: DefaultCalendarHref, DisplayName: DefaultCalendarName}
			if err := store.CalendarCreate(tx, &c); err != nil {
				return fmt.Errorf("creating default calendar: %v", err)
			}
			cals = []store.Calendar{c}
			return nil
		})
	}
	for _, c := range cals {
		l = append(l, b.calendar(c))
	}
	return
}

func (b *backend) getCalendar(tx *bstore.Tx, p string) (store.Calendar, error) {
	href, obj, err := b.splitPath(p)
	if err != nil {
		return store.Calendar{}, err
	}
	if obj != "" {
		return store.Calendar{}, notFound(fmt.Errorf("not a calendar: %q", p))
	}
	c, err := store.CalendarGet(tx, href)
	if err == store.ErrCalendarNotFound {
		return c, notFound(err)
	}
	return c, err
}

func (b *backend) GetCalendar(ctx context.Context, p string) (cal *caldav.Calendar, rerr error) {
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		c, err := b.getCalendar(tx, p)
		if err == nil {
			v := b.calendar(c)
			cal = &v
		}
		return err
	})
	return
}

func (b *backend) CreateCalendar(ctx context.Context, cal *caldav.Calendar) error {
	href, obj, err := b.splitPath(cal.Path)
	if err != nil {
		return err
	}
	if obj != "" {
		return webdav.NewHTTPError(http.StatusForbidden, fmt.Errorf("not a calendar path"))
	}
	// Calendars hold events only. A client asking for something else, such as a task list
	// (VTODO), is told so; creating it anyway as an event calendar makes the client miss its
	// task list and make another on every sync.
	if len(cal.SupportedComponentSet) > 0 && !slices.Contains(cal.SupportedComponentSet, ical.CompEvent) {
		return caldav.NewPreconditionError(caldav.PreconditionSupportedCalendarComponent)
	}
	return b.acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		err := store.CalendarCreate(tx, &store.Calendar{Href: href, DisplayName: cal.Name, Description: cal.Description, Color: cal.Color, Order: cal.Order})
		switch err {
		case store.ErrCalendarExists:
			// RFC 4791 section 5.3.1: MKCALENDAR on an existing resource fails.
			return webdav.NewHTTPError(http.StatusMethodNotAllowed, err)
		case store.ErrCalendarBadHref, store.ErrCalendarTooMany:
			return webdav.NewHTTPError(http.StatusForbidden, err)
		}
		return err
	})
}

func (b *backend) UpdateCalendar(ctx context.Context, cal *caldav.Calendar) error {
	return b.acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		c, err := b.getCalendar(tx, cal.Path)
		if err != nil {
			return err
		}
		return store.CalendarUpdate(tx, c.Href, cal.Name, cal.Description, cal.Color, cal.Order)
	})
}

func (b *backend) DeleteCalendar(ctx context.Context, p string) error {
	return b.acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		c, err := b.getCalendar(tx, p)
		if err != nil {
			return err
		}
		return store.CalendarDelete(tx, c.Href)
	})
}

// calendarPath returns the path of the calendar holding the object at p.
func calendarPath(p string) string {
	return p[:strings.LastIndex(strings.TrimSuffix(p, "/"), "/")+1]
}

func (b *backend) GetCalendarObject(ctx context.Context, p string, req *caldav.CalendarCompRequest) (co *caldav.CalendarObject, rerr error) {
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		c, err := b.getCalendar(tx, calendarPath(p))
		if err != nil {
			return err
		}
		_, obj, err := b.splitPath(p)
		if err != nil {
			return err
		}
		if obj == "" {
			return notFound(fmt.Errorf("not a calendar object: %q", p))
		}
		o, err := store.CalendarObjectGet(tx, c.ID, obj)
		if err == store.ErrCalendarObjNotFound {
			return notFound(err)
		} else if err != nil {
			return err
		}
		v, err := b.object(calendarPath(p), o)
		co = &v
		return err
	})
	return
}

func (b *backend) ListCalendarObjects(ctx context.Context, p string, req *caldav.CalendarCompRequest) (l []caldav.CalendarObject, rerr error) {
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		c, err := b.getCalendar(tx, p)
		if err != nil {
			return err
		}
		objs, err := store.CalendarObjectList(tx, c.ID)
		if err != nil {
			return err
		}
		for _, o := range objs {
			v, err := b.object(p, o)
			if err != nil {
				return err
			}
			l = append(l, v)
		}
		return nil
	})
	return
}

// queryRange returns the time range of an event query (a VCALENDAR filter
// with a VEVENT filter holding a time-range), zero when there is none.
func queryRange(query *caldav.CalendarQuery) (start, end time.Time) {
	for _, cf := range query.CompFilter.Comps {
		if cf.Name == ical.CompEvent {
			return cf.Start, cf.End
		}
	}
	return
}

func (b *backend) QueryCalendarObjects(ctx context.Context, p string, query *caldav.CalendarQuery) (l []caldav.CalendarObject, rerr error) {
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		c, err := b.getCalendar(tx, p)
		if err != nil {
			return err
		}
		start, end := queryRange(query)
		objs, err := store.CalendarObjectsInRange(tx, c.ID, start, end)
		if err != nil {
			return err
		}
		for _, o := range objs {
			v, err := b.object(p, o)
			if err != nil {
				return err
			}
			l = append(l, v)
		}
		return nil
	})
	if rerr != nil {
		return nil, rerr
	}
	return caldav.Filter(query, l)
}

// spans returns the UTC times an object spans, for narrowing range queries. End
// is zero when an event repeats, or start too when an event has no usable start:
// such objects are returned for every range, and the query filter decides.
func spans(cal *ical.Calendar) (start, end time.Time) {
	repeats := false
	for _, comp := range cal.Children {
		if comp.Name != ical.CompEvent {
			continue
		}
		ev := ical.Event{Component: comp}
		s, err := ev.DateTimeStart(time.UTC)
		if err != nil || s.IsZero() {
			return time.Time{}, time.Time{}
		}
		e, err := ev.DateTimeEnd(time.UTC)
		if err != nil || e.Before(s) {
			e = s
		}
		// An all-day event's date has no time zone. Widen it by a day on each side
		// so it matches in every zone.
		if p := comp.Props.Get(ical.PropDateTimeStart); p != nil && p.ValueType() == ical.ValueDate {
			s = s.Add(-24 * time.Hour)
			e = e.Add(24 * time.Hour)
		}
		if comp.Props.Get(ical.PropRecurrenceRule) != nil || comp.Props.Get(ical.PropRecurrenceDates) != nil {
			repeats = true
		}
		if start.IsZero() || s.Before(start) {
			start = s
		}
		if e.After(end) {
			end = e
		}
	}
	if repeats {
		end = time.Time{}
	}
	return start, end
}

func preconditionFailed(format string, args ...any) error {
	return webdav.NewHTTPError(http.StatusPreconditionFailed, fmt.Errorf(format, args...))
}

func (b *backend) PutCalendarObject(ctx context.Context, p string, cal *ical.Calendar, opts *caldav.PutCalendarObjectOptions) (co *caldav.CalendarObject, rerr error) {
	eventType, uid, err := caldav.ValidateCalendarObject(cal)
	if err != nil {
		return nil, caldav.NewPreconditionError(caldav.PreconditionValidCalendarObjectResource)
	}
	if eventType != ical.CompEvent {
		return nil, caldav.NewPreconditionError(caldav.PreconditionSupportedCalendarComponent)
	}
	if uid == "" {
		return nil, caldav.NewPreconditionError(caldav.PreconditionValidCalendarObjectResource)
	}
	var buf bytes.Buffer
	if err := ical.NewEncoder(&buf).Encode(cal); err != nil {
		return nil, caldav.NewPreconditionError(caldav.PreconditionValidCalendarData)
	}
	data := buf.String()
	if len(data) > store.CalendarMaxObjectSize {
		return nil, caldav.NewPreconditionError(caldav.PreconditionMaxResourceSize)
	}
	start, end := spans(cal)

	rerr = b.acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		c, err := b.getCalendar(tx, calendarPath(p))
		if err != nil {
			return err
		}
		_, obj, err := b.splitPath(p)
		if err != nil {
			return err
		}
		if obj == "" {
			return webdav.NewHTTPError(http.StatusForbidden, fmt.Errorf("not a calendar object path"))
		}

		existing, err := store.CalendarObjectGet(tx, c.ID, obj)
		exists := err == nil
		if err != nil && err != store.ErrCalendarObjNotFound {
			return err
		}
		if opts.IfNoneMatch.IsSet() {
			if opts.IfNoneMatch.IsWildcard() && exists {
				return preconditionFailed("object exists")
			} else if !opts.IfNoneMatch.IsWildcard() && exists {
				if ok, err := opts.IfNoneMatch.MatchETag(existing.ETag); err != nil || ok {
					return preconditionFailed("etag matches")
				}
			}
		}
		if opts.IfMatch.IsSet() {
			if !exists {
				return preconditionFailed("object does not exist")
			} else if !opts.IfMatch.IsWildcard() {
				if ok, err := opts.IfMatch.MatchETag(existing.ETag); err != nil || !ok {
					return preconditionFailed("etag does not match")
				}
			}
		}

		o, _, err := store.CalendarObjectPut(tx, c.ID, obj, uid, data, start, end)
		switch err {
		case nil:
		case store.ErrCalendarUIDConflict:
			return caldav.NewPreconditionError(caldav.PreconditionNoUIDConflict)
		case store.ErrCalendarBadHref:
			return webdav.NewHTTPError(http.StatusForbidden, err)
		case store.ErrCalendarObjTooLarge:
			return caldav.NewPreconditionError(caldav.PreconditionMaxResourceSize)
		default:
			return err
		}
		co = &caldav.CalendarObject{
			Path:          p,
			ModTime:       o.Modified,
			ContentLength: int64(len(o.Data)),
			ETag:          o.ETag,
			Data:          cal,
		}
		return nil
	})
	return
}

func (b *backend) DeleteCalendarObject(ctx context.Context, p string) error {
	return b.acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		c, err := b.getCalendar(tx, calendarPath(p))
		if err != nil {
			return err
		}
		_, obj, err := b.splitPath(p)
		if err != nil {
			return err
		}
		if obj == "" {
			return notFound(fmt.Errorf("not a calendar object: %q", p))
		}
		err = store.CalendarObjectDelete(tx, c.ID, obj)
		if err == store.ErrCalendarObjNotFound {
			return notFound(err)
		}
		return err
	})
}

func (b *backend) SyncCalendar(ctx context.Context, p string, query *caldav.SyncQuery) (resp *caldav.SyncResponse, rerr error) {
	modseq, err := parseSyncToken(query.SyncToken)
	if err != nil {
		return nil, err
	}
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		c, err := b.getCalendar(tx, p)
		if err != nil {
			return err
		}
		changed, deleted, current, err := store.CalendarChanges(tx, c.ID, modseq)
		if err == store.ErrCalendarSyncToken {
			return caldav.ErrInvalidSyncToken
		} else if err != nil {
			return err
		}
		resp = &caldav.SyncResponse{SyncToken: syncToken(current)}
		for _, o := range changed {
			v, err := b.object(p, o)
			if err != nil {
				return err
			}
			resp.Updated = append(resp.Updated, v)
		}
		for _, o := range deleted {
			resp.Deleted = append(resp.Deleted, p+url.PathEscape(o.Href))
		}
		return nil
	})
	return
}

package caldavsrv

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-webdav"
	"github.com/emersion/go-webdav/caldav"

	"github.com/mjl-/mox/davauth"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
)

var ctxbg = context.Background()

func tcheck(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %s", msg, err)
	}
}

func event(uid, summary string, start time.Time, rrule string) *ical.Calendar {
	cal := ical.NewCalendar()
	cal.Props.SetText(ical.PropVersion, "2.0")
	cal.Props.SetText(ical.PropProductID, "-//test//EN")
	ev := ical.NewEvent()
	ev.Props.SetText(ical.PropUID, uid)
	ev.Props.SetText(ical.PropSummary, summary)
	ev.Props.SetDateTime(ical.PropDateTimeStamp, start)
	ev.Props.SetDateTime(ical.PropDateTimeStart, start)
	ev.Props.SetDateTime(ical.PropDateTimeEnd, start.Add(time.Hour))
	if rrule != "" {
		ev.Props.Set(&ical.Prop{Name: ical.PropRecurrenceRule, Value: rrule, Params: ical.Params{}})
	}
	cal.Children = append(cal.Children, ev.Component)
	return cal
}

func TestServer(t *testing.T) {
	mox.LimitersInit()
	os.RemoveAll("../testdata/caldavsrv/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/caldavsrv/mox.conf")
	mox.MustLoadConfig(true, false)
	tcheck(t, store.Init(ctxbg), "store init")
	defer func() {
		tcheck(t, store.Close(), "store close")
	}()
	defer store.Switchboard()()

	log := mlog.New("caldavsrv", nil)
	for _, name := range []string{"mjl", "other", "system"} {
		acc, err := store.OpenAccount(log, name, false)
		tcheck(t, err, "open account")
		tcheck(t, acc.SetPassword(log, "test1234"), "set password")
		tcheck(t, acc.Close(), "close account")
	}

	mux := http.NewServeMux()
	mux.Handle("/dav/cal/", NewServer("/dav/cal/", false))
	mux.Handle("/.well-known/caldav", davauth.WellKnownHandler("/dav/cal/"))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	do := func(method, path, user, body string, header map[string]string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		tcheck(t, err, "request")
		req.SetBasicAuth(user, "test1234")
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		tcheck(t, err, "do")
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		tcheck(t, err, "read body")
		return resp.StatusCode, string(data)
	}

	// Sign-in: wrong password and no credentials are refused.
	req, err := http.NewRequest("PROPFIND", srv.URL+"/dav/cal/", nil)
	tcheck(t, err, "request")
	req.SetBasicAuth("mjl@mox.example", "wrong")
	resp, err := http.DefaultClient.Do(req)
	tcheck(t, err, "do")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: status %d, want 401", resp.StatusCode)
	}
	// A send key is for submission only, never for calendars.
	sysAcc, err := store.OpenAccount(log, "system", false)
	tcheck(t, err, "open account")
	key, _, err := sysAcc.SendKeyCreate(ctxbg, "website")
	tcheck(t, err, "create send key")
	tcheck(t, sysAcc.Close(), "close account")
	req, err = http.NewRequest("PROPFIND", srv.URL+"/dav/cal/", nil)
	tcheck(t, err, "request")
	req.SetBasicAuth("system@mox.example", key)
	resp, err = http.DefaultClient.Do(req)
	tcheck(t, err, "do")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("send key on caldav: status %d, want 401", resp.StatusCode)
	}

	// A system account's right password is refused too.
	if status, body := do("PROPFIND", "/dav/cal/", "system@mox.example", "", nil); status != http.StatusUnauthorized || !strings.Contains(body, "disabled") {
		t.Fatalf("system account: status %d, body %q, want 401 saying login is disabled", status, body)
	}

	// Discovery: the well-known address leads to the root, where the principal
	// and calendar home are found.
	client, err := caldav.NewClient(webdav.HTTPClientWithBasicAuth(nil, "mjl@mox.example", "test1234"), srv.URL+"/.well-known/caldav")
	tcheck(t, err, "client")
	principal, err := client.FindCurrentUserPrincipal(ctxbg)
	tcheck(t, err, "find principal")
	if principal != "/dav/cal/mjl/" {
		t.Fatalf("principal %q", principal)
	}
	home, err := client.FindCalendarHomeSet(ctxbg, principal)
	tcheck(t, err, "find home")
	if home != "/dav/cal/mjl/calendars/" {
		t.Fatalf("home %q", home)
	}

	// MKCALENDAR with a name and colour.
	code, body := do("MKCALENDAR", "/dav/cal/mjl/calendars/work/", "mjl@mox.example", `<c:mkcalendar xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:a="http://apple.com/ns/ical/">
  <d:set><d:prop><d:displayname>Work</d:displayname><a:calendar-color>#3b82f6</a:calendar-color></d:prop></d:set>
</c:mkcalendar>`, map[string]string{"Content-Type": "application/xml"})
	if code != http.StatusCreated {
		t.Fatalf("mkcalendar: %d %s", code, body)
	}
	cals, err := client.FindCalendars(ctxbg, home)
	tcheck(t, err, "find calendars")
	if len(cals) != 1 || cals[0].Name != "Work" || cals[0].Color != "#3b82f6" || cals[0].Path != "/dav/cal/mjl/calendars/work/" {
		t.Fatalf("calendars %+v", cals)
	}

	// A task list (VTODO only, as iOS Reminders asks for) is refused with the precondition, and
	// no calendar appears.
	code, body = do("MKCALENDAR", "/dav/cal/mjl/calendars/tasks/", "mjl@mox.example", `<c:mkcalendar xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:set><d:prop><d:displayname>Tasks</d:displayname><c:supported-calendar-component-set><c:comp name="VTODO"/></c:supported-calendar-component-set></d:prop></d:set>
</c:mkcalendar>`, map[string]string{"Content-Type": "text/xml"})
	if code != http.StatusConflict || !strings.Contains(body, "supported-calendar-component") {
		t.Fatalf("mkcalendar for tasks: %d %s", code, body)
	}
	if cals, err := client.FindCalendars(ctxbg, home); err != nil || len(cals) != 1 {
		t.Fatalf("calendars after refused task list: %+v %v", cals, err)
	}

	// Another account's resources don't exist for mjl.
	if code, _ := do("PROPFIND", "/dav/cal/other/calendars/", "mjl@mox.example", "", map[string]string{"Depth": "0"}); code != http.StatusNotFound {
		t.Fatalf("other account's home: status %d, want 404", code)
	}

	// Put two events, one repeating weekly.
	day := time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	one, err := client.PutCalendarObject(ctxbg, "/dav/cal/mjl/calendars/work/one.ics", event("uid-1", "Review", day, ""), nil)
	tcheck(t, err, "put one")
	_, err = client.PutCalendarObject(ctxbg, "/dav/cal/mjl/calendars/work/two.ics", event("uid-2", "Team sync", day.Add(-7*24*time.Hour), "FREQ=WEEKLY"), nil)
	tcheck(t, err, "put two")

	// The same UID under another name is refused.
	if _, err := client.PutCalendarObject(ctxbg, "/dav/cal/mjl/calendars/work/three.ics", event("uid-1", "Copy", day, ""), nil); err == nil {
		t.Fatalf("put with a uid already used: no error")
	}

	// A range query a month later finds only the repeating event.
	query := func(start, end time.Time) []string {
		t.Helper()
		objs, err := client.QueryCalendar(ctxbg, "/dav/cal/mjl/calendars/work/", &caldav.CalendarQuery{
			CompRequest: caldav.CalendarCompRequest{Name: "VCALENDAR", AllProps: true, AllComps: true},
			CompFilter: caldav.CompFilter{Name: "VCALENDAR", Comps: []caldav.CompFilter{{
				Name: "VEVENT", Start: start, End: end,
			}}},
		})
		tcheck(t, err, "query")
		var l []string
		for _, o := range objs {
			l = append(l, o.Path)
		}
		return l
	}
	if l := query(day.Add(-time.Hour), day.Add(2*time.Hour)); len(l) != 2 {
		t.Fatalf("query on the day: %v", l)
	}
	if l := query(day.Add(28*24*time.Hour-time.Hour), day.Add(28*24*time.Hour+2*time.Hour)); len(l) != 1 || !strings.HasSuffix(l[0], "two.ics") {
		t.Fatalf("query a month later: %v", l)
	}

	// A stale ETag is refused.
	code, _ = do("PUT", "/dav/cal/mjl/calendars/work/one.ics", "mjl@mox.example", "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:uid-1\r\nDTSTAMP:20260504T090000Z\r\nDTSTART:20260504T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", map[string]string{"Content-Type": "text/calendar", "If-Match": `"stale"`})
	if code != http.StatusPreconditionFailed {
		t.Fatalf("stale etag: status %d, want 412", code)
	}
	_, err = client.PutCalendarObject(ctxbg, one.Path, event("uid-1", "Review, moved", day.Add(time.Hour), ""), &caldav.PutCalendarObjectOptions{IfMatch: webdav.ConditionalMatch(`"` + one.ETag + `"`)})
	tcheck(t, err, "put with current etag")

	// Sync: from the start, then after a delete.
	sync, err := client.SyncCollection(ctxbg, "/dav/cal/mjl/calendars/work/", &caldav.SyncQuery{})
	tcheck(t, err, "sync")
	if len(sync.Updated) != 2 || sync.SyncToken == "" {
		t.Fatalf("first sync: %+v", sync)
	}
	code, _ = do("DELETE", "/dav/cal/mjl/calendars/work/two.ics", "mjl@mox.example", "", nil)
	if code != http.StatusNoContent {
		t.Fatalf("delete: status %d", code)
	}
	sync2, err := client.SyncCollection(ctxbg, "/dav/cal/mjl/calendars/work/", &caldav.SyncQuery{SyncToken: sync.SyncToken})
	tcheck(t, err, "sync again")
	if len(sync2.Updated) != 0 || len(sync2.Deleted) != 1 || !strings.HasSuffix(sync2.Deleted[0], "two.ics") {
		t.Fatalf("sync after delete: %+v", sync2)
	}
	if _, err := client.SyncCollection(ctxbg, "/dav/cal/mjl/calendars/work/", &caldav.SyncQuery{SyncToken: "bogus"}); err == nil {
		t.Fatalf("sync with a bogus token: no error")
	}

	// Rename and recolour, then delete the calendar.
	code, body = do("PROPPATCH", "/dav/cal/mjl/calendars/work/", "mjl@mox.example", `<d:propertyupdate xmlns:d="DAV:" xmlns:a="http://apple.com/ns/ical/">
  <d:set><d:prop><d:displayname>Office</d:displayname><a:calendar-color>#ff0000</a:calendar-color></d:prop></d:set>
</d:propertyupdate>`, map[string]string{"Content-Type": "application/xml"})
	if code != http.StatusMultiStatus || !strings.Contains(body, "200") {
		t.Fatalf("proppatch: %d %s", code, body)
	}
	cals, err = client.FindCalendars(ctxbg, home)
	tcheck(t, err, "find calendars")
	if len(cals) != 1 || cals[0].Name != "Office" || cals[0].Color != "#ff0000" {
		t.Fatalf("after proppatch: %+v", cals)
	}
	// An iPhone sets its list order on every calendar, and counts a refusal as a failed sync.
	code, body = do("PROPPATCH", "/dav/cal/mjl/calendars/work/", "mjl@mox.example", `<d:propertyupdate xmlns:d="DAV:" xmlns:a="http://apple.com/ns/ical/">
  <d:set><d:prop><a:calendar-order>3</a:calendar-order></d:prop></d:set>
</d:propertyupdate>`, map[string]string{"Content-Type": "application/xml"})
	if code != http.StatusMultiStatus || strings.Contains(body, "403") {
		t.Fatalf("proppatch calendar-order: %d %s", code, body)
	}
	code, body = do("PROPFIND", "/dav/cal/mjl/calendars/work/", "mjl@mox.example", `<d:propfind xmlns:d="DAV:" xmlns:a="http://apple.com/ns/ical/"><d:prop><a:calendar-order/><d:displayname/></d:prop></d:propfind>`, map[string]string{"Content-Type": "application/xml", "Depth": "0"})
	if code != http.StatusMultiStatus || !strings.Contains(body, ">3</") || !strings.Contains(body, "Office") {
		t.Fatalf("propfind calendar-order: %d %s", code, body)
	}
	if code, _ := do("DELETE", "/dav/cal/mjl/calendars/work/", "mjl@mox.example", "", nil); code != http.StatusNoContent {
		t.Fatalf("delete calendar: status %d", code)
	}
	// An account without calendars gets the default one when a client next looks, so there is
	// always somewhere to put an event.
	cals, err = client.FindCalendars(ctxbg, home)
	tcheck(t, err, "find calendars")
	if len(cals) != 1 || cals[0].Name != DefaultCalendarName || cals[0].Path != "/dav/cal/mjl/calendars/"+DefaultCalendarHref+"/" {
		t.Fatalf("after delete: %+v", cals)
	}
}

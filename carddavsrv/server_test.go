package carddavsrv

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/emersion/go-vcard"
	"github.com/emersion/go-webdav"
	"github.com/emersion/go-webdav/carddav"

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

func setup(t *testing.T) func() {
	t.Helper()
	mox.LimitersInit()
	os.RemoveAll("../testdata/carddavsrv/data")
	mox.Context = ctxbg
	mox.ConfigStaticPath = filepath.FromSlash("../testdata/carddavsrv/mox.conf")
	mox.MustLoadConfig(true, false)
	tcheck(t, store.Init(ctxbg), "store init")
	switchStop := store.Switchboard()
	return func() {
		switchStop()
		tcheck(t, store.Close(), "store close")
	}
}

func card(uid, name, email string) vcard.Card {
	c := vcard.Card{}
	c.SetValue(vcard.FieldVersion, "3.0")
	c.SetValue(vcard.FieldUID, uid)
	c.SetValue(vcard.FieldFormattedName, name)
	c.AddValue(vcard.FieldEmail, email)
	return c
}

func TestServer(t *testing.T) {
	defer setup(t)()

	log := mlog.New("carddavsrv", nil)
	for _, name := range []string{"mjl", "other"} {
		acc, err := store.OpenAccount(log, name, false)
		tcheck(t, err, "open account")
		tcheck(t, acc.SetPassword(log, "test1234"), "set password")
		tcheck(t, acc.Close(), "close account")
	}

	mux := http.NewServeMux()
	mux.Handle("/dav/card/", NewServer("/dav/card/", false))
	mux.Handle("/.well-known/carddav", davauth.WellKnownHandler("/dav/card/"))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	do := func(method, path, body string, header map[string]string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		tcheck(t, err, "request")
		req.SetBasicAuth("mjl@mox.example", "test1234")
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

	// Discovery, as the webmail does it: principal, home, the one address book, made on first list.
	client, err := carddav.NewClient(webdav.HTTPClientWithBasicAuth(nil, "mjl@mox.example", "test1234"), srv.URL+"/.well-known/carddav")
	tcheck(t, err, "client")
	principal, err := client.FindCurrentUserPrincipal(ctxbg)
	tcheck(t, err, "find principal")
	if principal != "/dav/card/mjl/" {
		t.Fatalf("principal %q", principal)
	}
	home, err := client.FindAddressBookHomeSet(ctxbg, principal)
	tcheck(t, err, "find home")
	if home != "/dav/card/mjl/contacts/" {
		t.Fatalf("home %q", home)
	}
	books, err := client.FindAddressBooks(ctxbg, home)
	tcheck(t, err, "find address books")
	book := "/dav/card/mjl/contacts/" + DefaultAddressBookHref + "/"
	if len(books) != 1 || books[0].Path != book || books[0].Name != DefaultAddressBookName {
		t.Fatalf("address books %+v", books)
	}

	// One address book: another can't be made, and this one can't be deleted.
	if code, _ := do("MKCOL", "/dav/card/mjl/contacts/work/", "", nil); code != http.StatusForbidden {
		t.Fatalf("mkcol: status %d, want 403", code)
	}
	if code, _ := do("DELETE", book, "", nil); code != http.StatusForbidden {
		t.Fatalf("delete address book: status %d, want 403", code)
	}

	// Another account's resources don't exist for mjl.
	if code, _ := do("PROPFIND", "/dav/card/other/contacts/", "", map[string]string{"Depth": "0"}); code != http.StatusNotFound {
		t.Fatalf("other account's home: status %d, want 404", code)
	}

	alice, err := client.PutAddressObject(ctxbg, book+"alice.vcf", card("uid-alice", "Alice", "alice@example.org"), nil)
	tcheck(t, err, "put alice")
	_, err = client.PutAddressObject(ctxbg, book+"bob.vcf", card("uid-bob", "Bob", "bob@example.org"), nil)
	tcheck(t, err, "put bob")

	// The same UID under another name is refused with the precondition.
	code, body := do("PUT", book+"copy.vcf", "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:uid-alice\r\nFN:Copy\r\nEND:VCARD\r\n", map[string]string{"Content-Type": "text/vcard"})
	if code != http.StatusConflict || !strings.Contains(body, "no-uid-conflict") {
		t.Fatalf("uid conflict: %d %s", code, body)
	}
	// A card without UID is refused.
	if code, _ := do("PUT", book+"nouid.vcf", "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Nobody\r\nEND:VCARD\r\n", map[string]string{"Content-Type": "text/vcard"}); code != http.StatusConflict {
		t.Fatalf("no uid: status %d, want 409", code)
	}
	// If-None-Match: * refuses to overwrite, as the webmail's move uses it.
	if code, _ := do("PUT", book+"alice.vcf", "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:uid-alice\r\nFN:Alice\r\nEND:VCARD\r\n", map[string]string{"Content-Type": "text/vcard", "If-None-Match": "*"}); code != http.StatusPreconditionFailed {
		t.Fatalf("if-none-match on existing: status %d, want 412", code)
	}

	// The webmail's query: all contacts with all properties.
	objs, err := client.QueryAddressBook(ctxbg, book, &carddav.AddressBookQuery{DataRequest: carddav.AddressDataRequest{AllProp: true}})
	tcheck(t, err, "query")
	if len(objs) != 2 || objs[0].Card.Value(vcard.FieldEmail) == "" {
		t.Fatalf("query: %+v", objs)
	}
	got, err := client.GetAddressObject(ctxbg, alice.Path)
	tcheck(t, err, "get")
	if got.Card.Value(vcard.FieldFormattedName) != "Alice" || got.ETag != alice.ETag {
		t.Fatalf("get: %+v", got)
	}

	// Sync from the start, then after a change and a delete, with a stale If-Match refused.
	sync, err := client.SyncCollection(ctxbg, book, &carddav.SyncQuery{})
	tcheck(t, err, "sync")
	if len(sync.Updated) != 2 || sync.SyncToken == "" {
		t.Fatalf("first sync: %+v", sync)
	}
	if code, _ := do("DELETE", book+"bob.vcf", "", map[string]string{"If-Match": `"stale"`}); code != http.StatusPreconditionFailed {
		t.Fatalf("delete with stale etag: status %d, want 412", code)
	}
	_, err = client.PutAddressObject(ctxbg, alice.Path, card("uid-alice", "Alice Liddell", "alice@example.org"), &carddav.PutAddressObjectOptions{IfMatch: webdav.ConditionalMatch(`"` + alice.ETag + `"`)})
	tcheck(t, err, "put with current etag")
	if code, _ := do("DELETE", book+"bob.vcf", "", nil); code != http.StatusNoContent {
		t.Fatalf("delete: status %d", code)
	}
	sync2, err := client.SyncCollection(ctxbg, book, &carddav.SyncQuery{SyncToken: sync.SyncToken})
	tcheck(t, err, "sync again")
	if len(sync2.Updated) != 1 || len(sync2.Deleted) != 1 || !strings.HasSuffix(sync2.Deleted[0], "bob.vcf") {
		t.Fatalf("sync after change and delete: %+v", sync2)
	}
	if _, err := client.SyncCollection(ctxbg, book, &carddav.SyncQuery{SyncToken: "bogus"}); err == nil {
		t.Fatalf("sync with a bogus token: no error")
	}

	// getctag for clients that poll it, and a rename.
	code, body = do("PROPPATCH", book, `<d:propertyupdate xmlns:d="DAV:"><d:set><d:prop><d:displayname>People</d:displayname></d:prop></d:set></d:propertyupdate>`, map[string]string{"Content-Type": "application/xml"})
	if code != http.StatusMultiStatus || !strings.Contains(body, "200") {
		t.Fatalf("proppatch: %d %s", code, body)
	}
	code, body = do("PROPFIND", book, `<d:propfind xmlns:d="DAV:" xmlns:cs="http://calendarserver.org/ns/"><d:prop><cs:getctag/><d:displayname/></d:prop></d:propfind>`, map[string]string{"Content-Type": "application/xml", "Depth": "0"})
	if code != http.StatusMultiStatus || !strings.Contains(body, "urn:x-mox:carddav:sync:") || !strings.Contains(body, "People") {
		t.Fatalf("propfind getctag: %d %s", code, body)
	}
}

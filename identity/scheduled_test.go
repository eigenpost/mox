package identity

import (
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/queue"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/store"
)

func TestScheduledEndpoints(t *testing.T) {
	defer setup(t)()
	tcheck(t, queue.Init(), "queue init")
	defer queue.Shutdown()
	c := newTClient(t)

	msg := "From: <alice@example.org>\r\nSubject: later\r\n\r\nbody\r\n"
	mf, err := store.CreateMessageTemp(log, "identity-test")
	tcheck(t, err, "create temp message")
	defer os.Remove(mf.Name())
	defer mf.Close()
	_, err = mf.Write([]byte(msg))
	tcheck(t, err, "write message")

	sendAt := time.Now().Add(300 * 24 * time.Hour).UTC().Truncate(time.Second)
	// add queues a message of account, scheduled when hold, and returns the
	// submission's id.
	add := func(account, from string, hold bool, rcpts ...string) int64 {
		t.Helper()
		fromAddr, err := smtp.ParseAddress(from)
		tcheck(t, err, "parse address")
		var qml []queue.Msg
		for _, rcpt := range rcpts {
			rcptAddr, err := smtp.ParseAddress(rcpt)
			tcheck(t, err, "parse address")
			qm := queue.MakeMsg(fromAddr.Path(), rcptAddr.Path(), false, false, int64(len(msg)), "<later@example.org>", nil, nil, time.Now(), "later")
			if hold {
				qm.NextAttempt = sendAt
				qm.FutureReleaseRequest = "until;" + sendAt.Format(time.RFC3339)
			}
			qml = append(qml, qm)
		}
		tcheck(t, queue.Add(ctxbg, log, account, mf, qml...), "queue add")
		if qml[0].BaseID != 0 {
			return qml[0].BaseID
		}
		return qml[0].ID
	}
	aliceID := add("alice", "alice@example.org", true, "x@example.com", "y@example.com")
	aliceSingle := add("alice", "alice@example.org", true, "z@example.com")
	add("alice", "alice@example.org", false, "now@example.com") // Not scheduled, not listed.
	bobID := add("bob", "bob@example.org", true, "x@example.com")

	_, alice, _, err := NewSession(ctxbg, "webmail", "alice", "alice@example.org", "", "")
	tcheck(t, err, "new session")
	_, aliceOther, _, err := NewSession(ctxbg, "other", "alice", "alice@example.org", "", "")
	tcheck(t, err, "new session")
	id := func(v int64) string { return strconv.FormatInt(v, 10) }

	// Another client's token, a bad token.
	expectErr(t, c.post("/identity/scheduled/list", "access_token", aliceOther), http.StatusUnauthorized, "invalid_token", "")
	expectErr(t, c.post("/identity/scheduled/cancel", "access_token", aliceOther, "id", id(aliceID)), http.StatusUnauthorized, "invalid_token", "")
	expectErr(t, c.post("/identity/scheduled/list", "access_token", "bogus"), http.StatusUnauthorized, "invalid_token", "")
	expectErr(t, c.postAs("webmail", otherSecret, "/identity/scheduled/list", "access_token", alice), http.StatusUnauthorized, "invalid_client", "")

	// Own messages only, one entry per submission.
	r := c.post("/identity/scheduled/list", "access_token", alice)
	expectStatus(t, r, http.StatusOK)
	l, _ := r.body["messages"].([]any)
	if len(l) != 2 {
		t.Fatalf("list: %v", r.body)
	}
	byID := map[float64]map[string]any{}
	for _, e := range l {
		m := e.(map[string]any)
		byID[m["id"].(float64)] = m
	}
	if m := byID[float64(aliceID)]; m == nil || m["sendAt"] != sendAt.Format(time.RFC3339) || m["recipients"] != float64(2) || m["state"] != "held" || m["messageId"] != "<later@example.org>" {
		t.Fatalf("list entry %v", byID)
	}
	if m := byID[float64(aliceSingle)]; m == nil || m["recipients"] != float64(1) || m["state"] != "held" || m["messageId"] != "<later@example.org>" {
		t.Fatalf("list entry %v", byID)
	}

	// Not another account's, not unknown, not a bad id.
	expectErr(t, c.post("/identity/scheduled/cancel", "access_token", alice, "id", id(bobID)), http.StatusNotFound, "not_found", "")
	expectErr(t, c.post("/identity/scheduled/release", "access_token", alice, "id", id(bobID)), http.StatusNotFound, "not_found", "")
	expectErr(t, c.post("/identity/scheduled/cancel", "access_token", alice, "id", "999"), http.StatusNotFound, "not_found", "")
	expectErr(t, c.post("/identity/scheduled/cancel", "access_token", alice, "id", "x"), http.StatusBadRequest, "invalid_request", "")

	// Cancel while sending: a delivery was attempted to one recipient.
	err = queue.DB.Write(ctxbg, func(tx *bstore.Tx) error {
		qm, err := bstore.QueryTx[queue.Msg](tx).FilterNonzero(queue.Msg{BaseID: aliceID}).Limit(1).Get()
		if err != nil {
			return err
		}
		qm.Attempts = 1
		return tx.Update(&qm)
	})
	tcheck(t, err, "mark attempted")
	r = c.post("/identity/scheduled/list", "access_token", alice)
	for _, e := range r.body["messages"].([]any) {
		if m := e.(map[string]any); m["id"] == float64(aliceID) && m["state"] != "sending" {
			t.Fatalf("state %v", m)
		}
	}
	expectErr(t, c.post("/identity/scheduled/cancel", "access_token", alice, "id", id(aliceID)), http.StatusConflict, "sending", "")
	expectErr(t, c.post("/identity/scheduled/release", "access_token", alice, "id", id(aliceID)), http.StatusNotFound, "not_found", "")

	// Release: due now.
	expectStatus(t, c.post("/identity/scheduled/release", "access_token", alice, "id", id(aliceSingle)), http.StatusNoContent)
	msgs, err := queue.List(ctxbg, queue.Filter{IDs: []int64{aliceSingle}}, queue.Sort{})
	tcheck(t, err, "queue list")
	if len(msgs) != 1 || msgs[0].NextAttempt.After(time.Now()) {
		t.Fatalf("released message %v", msgs)
	}

	// Cancel: gone from the queue and the list.
	expectStatus(t, c.post("/identity/scheduled/cancel", "access_token", alice, "id", id(aliceSingle)), http.StatusNoContent)
	expectErr(t, c.post("/identity/scheduled/cancel", "access_token", alice, "id", id(aliceSingle)), http.StatusNotFound, "not_found", "")
	r = c.post("/identity/scheduled/list", "access_token", alice)
	if l, _ := r.body["messages"].([]any); len(l) != 1 {
		t.Fatalf("list after cancel: %v", r.body)
	}

	// A setup token.
	setSecondFactor(t, "required")
	r = c.post("/identity/token", "grant_type", "password", "username", "bob@example.org", "password", testPassword)
	if !tokenClaims(t, r).Setup {
		t.Fatalf("no setup token")
	}
	for _, op := range []string{"list", "cancel", "release"} {
		expectErr(t, c.post("/identity/scheduled/"+op, "access_token", r.str("access_token"), "id", id(bobID)), http.StatusForbidden, "setup_required", "")
	}
	msgs, err = queue.List(ctxbg, queue.Filter{Account: "bob"}, queue.Sort{})
	tcheck(t, err, "queue list")
	if len(msgs) != 1 {
		t.Fatalf("bob's message changed: %v", msgs)
	}
}

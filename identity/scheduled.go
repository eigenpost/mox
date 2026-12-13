package identity

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/queue"
)

// scheduledMessage is a submission held in the queue for delivery later, as
// scheduled/list answers it.
type scheduledMessage struct {
	ID         int64  `json:"id"` // BaseID, or ID for a single recipient.
	SendAt     string `json:"sendAt"`
	Recipients int    `json:"recipients"`
	State      string `json:"state"` // "held" or "sending".
	// MessageID is the message's Message-ID header, with <>, by which the submitter finds
	// the id of what it just submitted: the SMTP reply doesn't carry it.
	MessageID string `json:"messageId"`
}

// sendAt returns when the sender asked a message to be sent: the value of
// HOLDUNTIL, the time of queueing plus HOLDFOR, or else the next attempt.
func sendAt(m queue.Msg) time.Time {
	kind, v, _ := strings.Cut(m.FutureReleaseRequest, ";")
	switch kind {
	case "until":
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t
		}
	case "for":
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return m.Queued.Add(time.Duration(n) * time.Second)
		}
	}
	return m.NextAttempt
}

// scheduled serves the person's scheduled messages in the queue: op is list,
// cancel or release. Like app passwords, not with a token for setting up a
// second factor.
func (h handler) scheduled(log mlog.Log, w http.ResponseWriter, r *http.Request, op string) {
	_, t, ok := h.personToken(log, w, r)
	if !ok {
		return
	}
	if t.Setup {
		writeError(log, w, http.StatusForbidden, "setup_required", "")
		return
	}
	accName := t.Subject

	if op == "list" {
		msgs, err := queue.List(r.Context(), queue.Filter{Account: accName}, queue.Sort{Asc: true})
		if err != nil {
			log.Errorx("listing scheduled messages", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return
		}
		l := []scheduledMessage{}
		index := map[int64]int{} // Submission ID to index in l.
		for _, m := range msgs {
			if m.FutureReleaseRequest == "" {
				continue
			}
			id := m.BaseID
			if id == 0 {
				id = m.ID
			}
			i, ok := index[id]
			if !ok {
				i = len(l)
				index[id] = i
				l = append(l, scheduledMessage{ID: id, SendAt: sendAt(m).UTC().Format(time.RFC3339), State: "held", MessageID: m.MessageID})
			}
			l[i].Recipients++
			if m.Attempts > 0 {
				l[i].State = "sending"
			}
		}
		writeJSON(log, w, http.StatusOK, struct {
			Messages []scheduledMessage `json:"messages"`
		}{l})
		return
	}

	id, err := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	switch op {
	case "cancel":
		err = queue.TakeBack(r.Context(), log, accName, id)
	case "release":
		err = queue.ReleaseNow(r.Context(), log, accName, id)
	default:
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, queue.ErrSending) && op == "cancel" {
		writeError(log, w, http.StatusConflict, "sending", "")
		return
	} else if errors.Is(err, queue.ErrNotFound) || errors.Is(err, queue.ErrSending) {
		// Release of a message being sent: it is no longer held.
		writeError(log, w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		log.Errorx("changing scheduled message", err, slog.String("op", op), slog.String("account", accName), slog.Int64("id", id))
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

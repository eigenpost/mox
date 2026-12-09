package identity

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/store"
	"github.com/mjl-/mox/webauth"
)

// appPassword is an app password as the app password endpoints answer it.
type appPassword struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Scope       string  `json:"scope"`
	Created     string  `json:"created"`
	LastUsed    *string `json:"lastUsed"`
	LastAddress string  `json:"lastAddress"`
	Password    string  `json:"password,omitempty"` // Only when just created.
}

func appPasswordJSON(ap store.AppPasswordInfo) appPassword {
	var lastUsed *string
	if ap.LastUsed != nil {
		s := ap.LastUsed.UTC().Format(time.RFC3339)
		lastUsed = &s
	}
	return appPassword{ap.ID, ap.Name, string(ap.Scope), ap.Created.UTC().Format(time.RFC3339), lastUsed, ap.LastAddress, ""}
}

// appPasswords serves the person's own app passwords: op is list, create or
// remove. The app authenticates as for the token endpoint, and passes the
// person's current access token, which names the account. Only an app's own
// tokens are accepted: a token that leaked from another app can't be used here.
func (h handler) appPasswords(log mlog.Log, w http.ResponseWriter, r *http.Request, op string) {
	peer := webauth.RemoteIP(log, h.forwarded, r)
	if peer == nil {
		http.Error(w, "500 - internal server error - cannot find remote ip", http.StatusInternalServerError)
		return
	}
	clientID, ok := h.clientAuth(log, w, r, peer)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}

	t, err := checkToken(r.Context(), r.PostForm.Get("access_token"))
	if err == nil && t.ClientID != clientID {
		err = fmt.Errorf("%w: token of another client", ErrInvalidToken)
	}
	if err == nil {
		// A system or disabled account can't use app passwords, nor make them.
		if conf, ok := mox.Conf.Account(t.Subject); !ok {
			err = fmt.Errorf("%w: unknown account", ErrInvalidToken)
		} else {
			err = store.LoginRefused(conf)
		}
	}
	if err != nil {
		if !errors.Is(err, ErrInvalidToken) && !errors.Is(err, store.ErrLoginDisabled) {
			log.Errorx("checking access token for app passwords", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return
		}
		log.Infox("app password request with bad access token", err, slog.String("client", clientID))
		writeError(log, w, http.StatusUnauthorized, "invalid_token", "")
		return
	}
	accName := t.Subject

	switch op {
	case "list":
		l, err := store.AppPasswords(r.Context(), accName)
		if err != nil {
			log.Errorx("listing app passwords", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return
		}
		resp := make([]appPassword, len(l))
		for i, ap := range l {
			resp[i] = appPasswordJSON(ap)
		}
		writeJSON(log, w, http.StatusOK, resp)

	case "create":
		name := r.PostForm.Get("name")
		scope := store.AppPasswordScope(r.PostForm.Get("scope"))
		value, ap, err := store.AppPasswordCreate(r.Context(), accName, name, scope)
		if errors.Is(err, store.ErrAppPasswordName) || errors.Is(err, store.ErrAppPasswordScope) {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		} else if errors.Is(err, store.ErrAppPasswordExists) {
			writeError(log, w, http.StatusConflict, "exists", "")
			return
		} else if err != nil {
			log.Errorx("creating app password", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return
		}
		log.Info("app password created", slog.String("account", accName), slog.String("name", ap.Name), slog.String("scope", string(ap.Scope)))
		v := appPasswordJSON(ap)
		v.Password = value
		writeJSON(log, w, http.StatusCreated, v)

	case "remove":
		id, err := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(log, w, http.StatusBadRequest, "invalid_request", "")
			return
		}
		err = store.AppPasswordRemove(r.Context(), accName, id)
		if errors.Is(err, store.ErrAppPasswordUnknown) {
			writeError(log, w, http.StatusNotFound, "not_found", "")
			return
		} else if err != nil {
			log.Errorx("removing app password", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return
		}
		log.Info("app password removed", slog.String("account", accName), slog.Int64("id", id))
		w.WriteHeader(http.StatusNoContent)

	default:
		http.NotFound(w, r)
	}
}

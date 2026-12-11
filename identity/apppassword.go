package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/smtp"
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

// personToken authenticates the app as for the token endpoint, and checks the
// person's current access token in form field access_token, which names the
// account. Only an app's own tokens are accepted: a token that leaked from another
// app can't be used. It writes the error response if it fails.
func (h handler) personToken(log mlog.Log, w http.ResponseWriter, r *http.Request) (clientID string, rt Token, ok bool) {
	peer := webauth.RemoteIP(log, h.forwarded, r)
	if peer == nil {
		http.Error(w, "500 - internal server error - cannot find remote ip", http.StatusInternalServerError)
		return "", Token{}, false
	}
	clientID, ok = h.clientAuth(log, w, r, peer)
	if !ok {
		return "", Token{}, false
	}
	if !parseForm(w, r) {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return "", Token{}, false
	}

	t, err := checkToken(r.Context(), r.PostForm.Get("access_token"))
	if err == nil && t.ClientID != clientID {
		err = fmt.Errorf("%w: token of another client", ErrInvalidToken)
	}
	if err == nil {
		// A system or disabled account can't use app passwords or factors, nor make them.
		if conf, ok := mox.Conf.Account(t.Subject); !ok {
			err = fmt.Errorf("%w: unknown account", ErrInvalidToken)
		} else {
			err = store.LoginRefused(conf)
		}
	}
	if err != nil {
		if !errors.Is(err, ErrInvalidToken) && !errors.Is(err, store.ErrLoginDisabled) {
			log.Errorx("checking access token", err)
			writeError(log, w, http.StatusInternalServerError, "server_error", "")
			return "", Token{}, false
		}
		log.Infox("identity request with bad access token", err, slog.String("client", clientID))
		writeError(log, w, http.StatusUnauthorized, "invalid_token", "")
		return "", Token{}, false
	}
	return clientID, t, true
}

// appPasswords serves the person's own app passwords: op is list, create,
// profile or remove. A token for setting up a second factor can't be used here. While the
// account's domain requires a second factor, creating one needs a token of a
// sign-in with one.
func (h handler) appPasswords(log mlog.Log, w http.ResponseWriter, r *http.Request, op string) {
	_, t, ok := h.personToken(log, w, r)
	if !ok {
		return
	}
	if t.Setup {
		writeError(log, w, http.StatusForbidden, "setup_required", "")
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
		if mox.Conf.SecondFactorRequired(accName) && !slices.ContainsFunc(t.AMR, func(m string) bool { return m != "pwd" }) {
			writeError(log, w, http.StatusForbidden, "factor_required", "")
			return
		}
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
		store.AppPasswordCreatedAlert(log, accName, ap, false, requestAddress(log, h.forwarded, r), sessionDevice(r.Context(), t))
		v := appPasswordJSON(ap)
		v.Password = value
		writeJSON(log, w, http.StatusCreated, v)

	case "profile":
		h.appPasswordProfile(log, w, r, t)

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

// requestAddress returns the visitor's address of a request to the factor or app
// password endpoints, for alerts: client_ip from a trusted proxy, else the peer.
// sessionDevice names the device of the session t belongs to, as it was when
// the person signed in, for an alert about what they did there. Without one,
// the app's name.
func sessionDevice(ctx context.Context, t Token) string {
	if s, err := store.IdentitySessionGet(ctx, t.SessionID); err == nil && s.UserAgent != "" {
		return s.UserAgent
	}
	return t.ClientName
}

func requestAddress(log mlog.Log, forwarded bool, r *http.Request) string {
	peer := webauth.RemoteIP(log, forwarded, r)
	if peer == nil {
		return ""
	}
	ip, _, ok := visitor(r, peer)
	if !ok {
		return ""
	}
	return ip.String()
}

// appPasswordProfile makes an app password as create does, and answers it inside
// a device profile instead of on its own: the person's app hands the profile to
// the device, which installs it with nothing typed. Everything that can be
// refused is checked before the app password exists; one made for a profile that
// then can't be built is removed again.
func (h handler) appPasswordProfile(log mlog.Log, w http.ResponseWriter, r *http.Request, t Token) {
	accName := t.Subject
	if mox.Conf.SecondFactorRequired(accName) && !slices.ContainsFunc(t.AMR, func(m string) bool { return m != "pwd" }) {
		writeError(log, w, http.StatusForbidden, "factor_required", "")
		return
	}
	name := r.PostForm.Get("name")
	scope := store.AppPasswordScope(r.PostForm.Get("scope"))
	fullName := r.PostForm.Get("fullName")
	description := strings.TrimSpace(r.PostForm.Get("description"))
	if len(fullName) > 256 || len(description) > 256 || !utf8.ValidString(description) || strings.ContainsFunc(description, unicode.IsControl) {
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	addr, err := smtp.ParseAddress(t.Email)
	if err != nil {
		log.Errorx("parsing address of access token", err, slog.String("account", accName))
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	srv, err := servers(addr, accName)
	if err != nil {
		log.Errorx("finding client settings for device profile", err, slog.String("account", accName))
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}
	mail, calendar := profileScope(scope)
	if !mail && srv.CalDAV == nil {
		// A calendar-only profile with no calendars would set up nothing.
		writeError(log, w, http.StatusBadRequest, "invalid_request", "")
		return
	}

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

	// Until the profile is answered, nobody can reach its app password: remove it
	// when the profile isn't, whether by an error or a panic.
	handedOut := false
	defer func() {
		if handedOut {
			return
		}
		if xerr := store.AppPasswordRemove(context.WithoutCancel(r.Context()), accName, ap.ID); xerr != nil {
			log.Errorx("removing app password of failed device profile", xerr, slog.String("account", accName), slog.Int64("id", ap.ID))
		}
	}()

	profile, signed, err := makeProfile(r.Context(), log, deviceProfile{
		Address:     addr.String(),
		FullName:    fullName,
		Description: description,
		Password:    value,
		ID:          ap.ID,
		Mail:        mail,
		Calendar:    calendar,
	}, srv, accName, time.Now())
	if err != nil {
		log.Errorx("making device profile", err, slog.String("account", accName))
		writeError(log, w, http.StatusInternalServerError, "server_error", "")
		return
	}

	handedOut = true
	log.Info("app password created for a device profile", slog.String("account", accName), slog.String("name", ap.Name), slog.String("scope", string(ap.Scope)), slog.Bool("signed", signed))
	store.AppPasswordCreatedAlert(log, accName, ap, false, requestAddress(log, h.forwarded, r), sessionDevice(r.Context(), t))
	writeJSON(log, w, http.StatusCreated, struct {
		appPassword
		Profile []byte `json:"profile"` // Base64, as JSON encodes bytes.
		Signed  bool   `json:"signed"`
	}{appPasswordJSON(ap), profile, signed})
}

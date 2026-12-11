package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/mlog"
)

// IdentityRefreshPrefix starts every refresh token of the identity service, so
// it is never taken for a password, send key or client secret.
const IdentityRefreshPrefix = "eprt_"

// IdentitySessionMaxUnused is how long a session lives without its refresh token
// being used.
const IdentitySessionMaxUnused = 30 * 24 * time.Hour

var (
	// ErrIdentitySessionUnknown is returned for a refresh token or session that is
	// unknown, ended, expired or of another client.
	ErrIdentitySessionUnknown = errors.New("unknown or ended session")

	// ErrIdentityRefreshReused is returned for a refresh token that was already
	// replaced by a newer one. Its session has been ended: either the app or someone
	// who stole the token used it twice, and we can't tell which.
	ErrIdentityRefreshReused = errors.New("refresh token used again, session ended")
)

// IdentitySession is one sign-in through the identity service by an app (client)
// to an account. The app gets short-lived access tokens for the session with a
// refresh token, which is replaced on every use.
type IdentitySession struct {
	ID          int64
	SessionID   string `bstore:"nonzero,unique"` // In access tokens as "sid".
	ClientID    string `bstore:"nonzero,index"`
	AccountName string `bstore:"nonzero,index"`

	// Address used at sign-in, in access tokens as "email".
	LoginAddress string

	// Hex SHA-256 of the current refresh token. The token is 32 random bytes, so a
	// plain hash is as safe to store as a bcrypt hash.
	RefreshHash string `bstore:"nonzero,unique"`

	// Hex SHA-256 of the refresh token that the current one replaced. When it is
	// used again, the session ends.
	PreviousRefreshHash string `bstore:"index"`

	Created      time.Time `bstore:"nonzero,default now"`
	LastUsed     time.Time `bstore:"nonzero,default now"` // Of the refresh token.
	LastRemoteIP string
	UserAgent    string
	Ended        time.Time // Zero while the session lives.

	// How the person signed in, as in the access tokens' "amr": "pwd", "otp" (an
	// authenticator app code), "hwk" (a passkey), "rec" (a recovery code). Empty for
	// sessions from before second factors, which were by password.
	AMR []string
}

// Methods returns the session's sign-in methods, "pwd" for sessions without.
func (s IdentitySession) Methods() []string {
	if len(s.AMR) == 0 {
		return []string{"pwd"}
	}
	return s.AMR
}

// Sessions that have ended, for connections signed in with a token to check
// often without a database read.
var identityEnded = struct {
	sync.Mutex
	m map[string]struct{}
}{m: map[string]struct{}{}}

func identityEndedLoad(ctx context.Context) error {
	l, err := bstore.QueryDB[IdentitySession](ctx, AuthDB).FilterFn(func(s IdentitySession) bool { return !s.Ended.IsZero() }).List()
	if err != nil {
		return fmt.Errorf("listing ended identity sessions: %v", err)
	}
	identityEnded.Lock()
	defer identityEnded.Unlock()
	identityEnded.m = map[string]struct{}{}
	for _, s := range l {
		identityEnded.m[s.SessionID] = struct{}{}
	}
	return nil
}

func identityEndedAdd(sids []string) {
	identityEnded.Lock()
	defer identityEnded.Unlock()
	for _, sid := range sids {
		identityEnded.m[sid] = struct{}{}
	}
}

// IdentitySessionEnded returns whether the session has ended. Connections signed
// in with an access token call it periodically, it does not read the database.
func IdentitySessionEnded(sid string) bool {
	identityEnded.Lock()
	defer identityEnded.Unlock()
	_, ok := identityEnded.m[sid]
	return ok
}

func identityRandom(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("reading random bytes: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func identityRefreshHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func newIdentityRefreshToken() (token, hash string, err error) {
	s, err := identityRandom(32)
	if err != nil {
		return "", "", err
	}
	token = IdentityRefreshPrefix + s
	return token, identityRefreshHash(token), nil
}

// IdentitySessionAdd starts a session after a successful password check, and
// returns it with its first refresh token. The token is not stored.
func IdentitySessionAdd(ctx context.Context, clientID, accountName, loginAddress, remoteIP, userAgent string) (IdentitySession, string, error) {
	return IdentitySessionAddAMR(ctx, clientID, accountName, loginAddress, remoteIP, userAgent, []string{"pwd"})
}

// IdentitySessionAddAMR is IdentitySessionAdd for a sign-in with the methods in
// amr, e.g. a password and a second factor.
func IdentitySessionAddAMR(ctx context.Context, clientID, accountName, loginAddress, remoteIP, userAgent string, amr []string) (IdentitySession, string, error) {
	sid, err := identityRandom(16)
	if err != nil {
		return IdentitySession{}, "", err
	}
	token, hash, err := newIdentityRefreshToken()
	if err != nil {
		return IdentitySession{}, "", err
	}
	now := time.Now()
	s := IdentitySession{
		SessionID:    sid,
		ClientID:     clientID,
		AccountName:  accountName,
		LoginAddress: loginAddress,
		RefreshHash:  hash,
		Created:      now,
		LastUsed:     now,
		LastRemoteIP: remoteIP,
		UserAgent:    userAgent,
		AMR:          amr,
	}
	if err := AuthDB.Insert(ctx, &s); err != nil {
		return IdentitySession{}, "", fmt.Errorf("adding identity session: %v", err)
	}
	return s, token, nil
}

// IdentitySessionRefresh replaces refreshToken of a session of clientID with a
// new one, which is returned with the session. Check is called with the session
// before anything changes, an error from it is returned as is and leaves the
// session and token as they were.
//
// For a token that is unknown, of another client, of an ended or expired session,
// ErrIdentitySessionUnknown is returned. For a token that was replaced already,
// the session is ended and ErrIdentityRefreshReused is returned.
func IdentitySessionRefresh(ctx context.Context, log mlog.Log, clientID, refreshToken, remoteIP string, check func(s IdentitySession) error) (IdentitySession, string, error) {
	if !strings.HasPrefix(refreshToken, IdentityRefreshPrefix) {
		return IdentitySession{}, "", ErrIdentitySessionUnknown
	}
	hash := identityRefreshHash(refreshToken)
	newToken, newHash, err := newIdentityRefreshToken()
	if err != nil {
		return IdentitySession{}, "", err
	}

	var s IdentitySession
	var ended, reused bool
	err = AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		var err error
		s, err = bstore.QueryTx[IdentitySession](tx).FilterNonzero(IdentitySession{RefreshHash: hash}).Get()
		if err == bstore.ErrAbsent {
			s, err = bstore.QueryTx[IdentitySession](tx).FilterNonzero(IdentitySession{PreviousRefreshHash: hash}).Get()
			if err == bstore.ErrAbsent {
				return ErrIdentitySessionUnknown
			} else if err != nil {
				return fmt.Errorf("looking up session by previous refresh token: %v", err)
			}
			if s.ClientID != clientID || !s.Ended.IsZero() {
				return ErrIdentitySessionUnknown
			}
			s.Ended = time.Now()
			ended, reused = true, true
			return tx.Update(&s)
		} else if err != nil {
			return fmt.Errorf("looking up session by refresh token: %v", err)
		}

		if s.ClientID != clientID || !s.Ended.IsZero() {
			return ErrIdentitySessionUnknown
		}
		now := time.Now()
		if now.Sub(s.LastUsed) > IdentitySessionMaxUnused {
			s.Ended = now
			ended = true
			return tx.Update(&s)
		}
		if err := check(s); err != nil {
			return err
		}
		s.PreviousRefreshHash = s.RefreshHash
		s.RefreshHash = newHash
		s.LastUsed = now
		if remoteIP != "" {
			s.LastRemoteIP = remoteIP
		}
		return tx.Update(&s)
	})
	if err != nil {
		return IdentitySession{}, "", err
	}
	if ended {
		identityEndedAdd([]string{s.SessionID})
		if reused {
			log.Info("identity refresh token used again, session ended",
				slog.String("account", s.AccountName),
				slog.String("client", s.ClientID),
				slog.String("sid", s.SessionID))
			return IdentitySession{}, "", ErrIdentityRefreshReused
		}
		return IdentitySession{}, "", ErrIdentitySessionUnknown
	}
	return s, newToken, nil
}

// IdentitySessionGet returns a session that has not ended, or
// ErrIdentitySessionUnknown.
func IdentitySessionGet(ctx context.Context, sid string) (IdentitySession, error) {
	s, err := bstore.QueryDB[IdentitySession](ctx, AuthDB).FilterNonzero(IdentitySession{SessionID: sid}).Get()
	if err == bstore.ErrAbsent {
		return IdentitySession{}, ErrIdentitySessionUnknown
	} else if err != nil {
		return IdentitySession{}, fmt.Errorf("looking up identity session: %v", err)
	}
	if !s.Ended.IsZero() {
		return IdentitySession{}, ErrIdentitySessionUnknown
	}
	return s, nil
}

// IdentitySessionAMRAdd adds a sign-in method to a live session, when the person
// set up their first second factor in it.
func IdentitySessionAMRAdd(ctx context.Context, sid, method string) error {
	return AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		s, err := bstore.QueryTx[IdentitySession](tx).FilterNonzero(IdentitySession{SessionID: sid}).Get()
		if err == bstore.ErrAbsent {
			return ErrIdentitySessionUnknown
		} else if err != nil {
			return fmt.Errorf("looking up identity session: %v", err)
		}
		if !s.Ended.IsZero() {
			return ErrIdentitySessionUnknown
		}
		amr := s.Methods()
		for _, m := range amr {
			if m == method {
				return nil
			}
		}
		s.AMR = append(append([]string{}, amr...), method)
		return tx.Update(&s)
	})
}

// identitySessionsEnd ends all live sessions matching filter, and returns how
// many it ended.
func identitySessionsEnd(ctx context.Context, log mlog.Log, filter func(s IdentitySession) bool) (int, error) {
	if AuthDB == nil {
		// Not running as server, e.g. during quickstart. There can't be sessions yet.
		return 0, nil
	}
	var sids []string
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		l, err := bstore.QueryTx[IdentitySession](tx).FilterFn(func(s IdentitySession) bool {
			return s.Ended.IsZero() && filter(s)
		}).List()
		if err != nil {
			return fmt.Errorf("listing identity sessions: %v", err)
		}
		now := time.Now()
		for _, s := range l {
			s.Ended = now
			if err := tx.Update(&s); err != nil {
				return fmt.Errorf("ending identity session: %v", err)
			}
			sids = append(sids, s.SessionID)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	identityEndedAdd(sids)
	if len(sids) > 0 {
		log.Info("identity sessions ended", slog.Int("count", len(sids)))
	}
	return len(sids), nil
}

// IdentitySessionEnd ends a session of clientID. A session that is unknown,
// already ended or of another client is left alone, without error: an app can
// only end its own sessions, and ending twice is fine.
func IdentitySessionEnd(ctx context.Context, log mlog.Log, clientID, sid string) error {
	_, err := identitySessionsEnd(ctx, log, func(s IdentitySession) bool {
		return s.SessionID == sid && s.ClientID == clientID
	})
	return err
}

// IdentitySessionsEndAccount ends all sessions of an account, e.g. when its
// password changes or the account is removed.
func IdentitySessionsEndAccount(ctx context.Context, log mlog.Log, accountName string) (int, error) {
	return identitySessionsEnd(ctx, log, func(s IdentitySession) bool {
		return s.AccountName == accountName
	})
}

// IdentitySessionsEndClient ends all sessions of a client, when it is removed.
func IdentitySessionsEndClient(ctx context.Context, log mlog.Log, clientID string) (int, error) {
	return identitySessionsEnd(ctx, log, func(s IdentitySession) bool {
		return s.ClientID == clientID
	})
}

// IdentitySessionsEndUnknownClients ends the sessions of clients that are no
// longer configured, at startup.
func IdentitySessionsEndUnknownClients(ctx context.Context, log mlog.Log, known func(clientID string) bool) (int, error) {
	return identitySessionsEnd(ctx, log, func(s IdentitySession) bool {
		return !known(s.ClientID)
	})
}

// identitySessionCleanup ends sessions unused for too long, and removes sessions
// that ended long ago. By then no access token of theirs is valid and no
// connection of theirs is open.
func identitySessionCleanup(ctx context.Context, log mlog.Log) error {
	now := time.Now()
	if _, err := identitySessionsEnd(ctx, log, func(s IdentitySession) bool {
		return now.Sub(s.LastUsed) > IdentitySessionMaxUnused
	}); err != nil {
		return err
	}

	var removed []string
	err := AuthDB.Write(ctx, func(tx *bstore.Tx) error {
		q := bstore.QueryTx[IdentitySession](tx).FilterFn(func(s IdentitySession) bool {
			return !s.Ended.IsZero() && now.Sub(s.Ended) > IdentitySessionMaxUnused
		})
		l, err := q.List()
		if err != nil {
			return fmt.Errorf("listing old identity sessions: %v", err)
		}
		for _, s := range l {
			if err := tx.Delete(&s); err != nil {
				return fmt.Errorf("removing old identity session: %v", err)
			}
			removed = append(removed, s.SessionID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	identityEnded.Lock()
	for _, sid := range removed {
		delete(identityEnded.m, sid)
	}
	identityEnded.Unlock()
	return nil
}

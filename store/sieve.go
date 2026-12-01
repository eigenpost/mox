package store

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/sieve"
)

// SieveScript is a Sieve script of an account, managed through ManageSieve. At
// most one script is active, it is run for incoming messages at delivery.
type SieveScript struct {
	ID      int64
	Name    string `bstore:"nonzero,unique"` // Compared case-sensitively, like ManageSieve does.
	Content string
	Active  bool
	Created time.Time `bstore:"default now"`
	Updated time.Time `bstore:"default now"`

	// Last time the account was sent a message about this script failing during
	// delivery. We only send one such message per day, a broken script would
	// otherwise cause a notice for each incoming message.
	ErrorNotified time.Time
}

// SieveVacationSent records automatic replies sent by the Sieve vacation action,
// so a sender gets at most one reply per period.
type SieveVacationSent struct {
	ID   int64
	Key  string    `bstore:"nonzero,unique"` // Handle, newline, lower-case sender address.
	Sent time.Time `bstore:"nonzero,index"`
}

// Limits on Sieve scripts per account, so ManageSieve can't fill the disk.
const (
	SieveMaxScriptSize = 128 * 1024
	SieveMaxScripts    = 32
	SieveMaxNameLen    = 128
)

var (
	ErrSieveNotFound  = errors.New("script not found")
	ErrSieveExists    = errors.New("script already exists")
	ErrSieveActive    = errors.New("script is active")
	ErrSieveTooLarge  = errors.New("script too large")
	ErrSieveTooMany   = errors.New("too many scripts")
	ErrSieveBadName   = errors.New("bad script name")
	ErrSieveBadScript = errors.New("bad script")
)

// SieveCheckName checks a script name. Names are UTF-8 without control
// characters, RFC 5804 section 1.6.
func SieveCheckName(name string) error {
	if name == "" || len(name) > SieveMaxNameLen {
		return ErrSieveBadName
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f || c >= 0x80 && c <= 0x9f || c == 0x2028 || c == 0x2029 || c == 0xfffd {
			return ErrSieveBadName
		}
	}
	return nil
}

// SieveScriptList returns all scripts of the account.
func SieveScriptList(tx *bstore.Tx) ([]SieveScript, error) {
	return bstore.QueryTx[SieveScript](tx).SortAsc("Name").List()
}

// SieveScriptGet returns the script with the name, or ErrSieveNotFound.
func SieveScriptGet(tx *bstore.Tx, name string) (SieveScript, error) {
	s, err := bstore.QueryTx[SieveScript](tx).FilterNonzero(SieveScript{Name: name}).Get()
	if err == bstore.ErrAbsent {
		return SieveScript{}, ErrSieveNotFound
	}
	return s, err
}

// SieveCheck returns whether a new script of size bytes would fit in the limits,
// with replace set if it replaces an existing script with the same name.
func SieveCheck(tx *bstore.Tx, size int64, replace bool) error {
	if size > SieveMaxScriptSize {
		return ErrSieveTooLarge
	}
	if replace {
		return nil
	}
	n, err := bstore.QueryTx[SieveScript](tx).Count()
	if err != nil {
		return fmt.Errorf("counting scripts: %v", err)
	}
	if n >= SieveMaxScripts {
		return ErrSieveTooMany
	}
	return nil
}

// SieveScriptPut adds or replaces a script. The script must be valid. An error
// wrapping ErrSieveBadScript, with the sieve.Error, is returned otherwise.
func SieveScriptPut(tx *bstore.Tx, name, content string) error {
	if err := SieveCheckName(name); err != nil {
		return err
	}
	s, err := SieveScriptGet(tx, name)
	if err != nil && err != ErrSieveNotFound {
		return err
	}
	exists := err == nil
	if err := SieveCheck(tx, int64(len(content)), exists); err != nil {
		return err
	}
	if _, err := sieve.Parse(content); err != nil {
		return fmt.Errorf("%w: %w", ErrSieveBadScript, err)
	}
	if exists {
		s.Content = content
		s.Updated = time.Now()
		return tx.Update(&s)
	}
	return tx.Insert(&SieveScript{Name: name, Content: content})
}

// SieveScriptSetActive makes the named script the active one, deactivating any
// other. An empty name deactivates all scripts.
func SieveScriptSetActive(tx *bstore.Tx, name string) error {
	if name != "" {
		s, err := SieveScriptGet(tx, name)
		if err != nil {
			return err
		}
		// Scripts were valid when stored, but check again in case a mox upgrade
		// changed what is accepted.
		if _, err := sieve.Parse(s.Content); err != nil {
			return fmt.Errorf("%w: %w", ErrSieveBadScript, err)
		}
	}
	l, err := SieveScriptList(tx)
	if err != nil {
		return err
	}
	for _, s := range l {
		active := s.Name == name
		if s.Active != active {
			s.Active = active
			if err := tx.Update(&s); err != nil {
				return err
			}
		}
	}
	return nil
}

// SieveScriptDelete removes a script. The active script cannot be removed.
func SieveScriptDelete(tx *bstore.Tx, name string) error {
	s, err := SieveScriptGet(tx, name)
	if err != nil {
		return err
	}
	if s.Active {
		return ErrSieveActive
	}
	return tx.Delete(&s)
}

// SieveScriptRename renames a script, keeping it active if it was.
func SieveScriptRename(tx *bstore.Tx, oldName, newName string) error {
	if err := SieveCheckName(newName); err != nil {
		return err
	}
	s, err := SieveScriptGet(tx, oldName)
	if err != nil {
		return err
	}
	if oldName == newName {
		return nil
	}
	if _, err := SieveScriptGet(tx, newName); err == nil {
		return ErrSieveExists
	} else if err != ErrSieveNotFound {
		return err
	}
	s.Name = newName
	s.Updated = time.Now()
	return tx.Update(&s)
}

// SieveActive returns the active script, with its compiled form, or nil if none
// is active. The returned error is not nil if the stored script no longer
// compiles, the SieveScript is returned in that case too.
func SieveActive(tx *bstore.Tx) (*SieveScript, *sieve.Script, error) {
	s, err := bstore.QueryTx[SieveScript](tx).FilterEqual("Active", true).Get()
	if err == bstore.ErrAbsent {
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, fmt.Errorf("looking up active script: %v", err)
	}
	c, err := sieveCompile(s.Content)
	return &s, c, err
}

// Compiled scripts are cached by content. Accounts are opened and closed for
// deliveries, so a cache on the account would not live long. The cache is
// cleared when it gets large, scripts are cheap to compile.
var sieveCache = struct {
	sync.Mutex
	scripts map[[sha256.Size]byte]*sieve.Script
}{scripts: map[[sha256.Size]byte]*sieve.Script{}}

const sieveCacheMax = 1000

func sieveCompile(content string) (*sieve.Script, error) {
	key := sha256.Sum256([]byte(content))
	sieveCache.Lock()
	c, ok := sieveCache.scripts[key]
	sieveCache.Unlock()
	if ok {
		return c, nil
	}
	c, err := sieve.Parse(content)
	if err != nil {
		return nil, err
	}
	sieveCache.Lock()
	defer sieveCache.Unlock()
	if len(sieveCache.scripts) >= sieveCacheMax {
		sieveCache.scripts = map[[sha256.Size]byte]*sieve.Script{}
	}
	sieveCache.scripts[key] = c
	return c, nil
}

// SieveVacationCheck returns whether a vacation reply may be sent for the key
// (handle and sender), not having sent one in the period. If so, it records the
// reply as sent now.
func SieveVacationCheck(tx *bstore.Tx, key string, period time.Duration) (bool, error) {
	now := time.Now()
	v, err := bstore.QueryTx[SieveVacationSent](tx).FilterNonzero(SieveVacationSent{Key: key}).Get()
	if err == bstore.ErrAbsent {
		// Clean up old records while we are here, they are no longer needed. Periods
		// are limited to a few months by the caller.
		_, err := bstore.QueryTx[SieveVacationSent](tx).FilterLess("Sent", now.Add(-365*24*time.Hour)).Delete()
		if err != nil {
			return false, fmt.Errorf("removing old vacation records: %v", err)
		}
		return true, tx.Insert(&SieveVacationSent{Key: key, Sent: now})
	} else if err != nil {
		return false, err
	}
	if now.Sub(v.Sent) < period {
		return false, nil
	}
	v.Sent = now
	return true, tx.Update(&v)
}

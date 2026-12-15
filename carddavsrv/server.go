// Package carddavsrv serves an account's contacts over CardDAV (RFC 6352), with
// sync-collection (RFC 6578), so contact apps on phones and desktops keep them
// in sync. Contacts are stored in the account database, see store.AddressBook.
// An account has one address book, made when first listed.
//
// Clients sign in as package davauth describes. URLs are:
//
//	<path>                                       root
//	<path><account>/                             the account's principal
//	<path><account>/contacts/                    its address book home
//	<path><account>/contacts/<book>/             the address book
//	<path><account>/contacts/<book>/<obj>.vcf    a contact
package carddavsrv

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/emersion/go-vcard"
	"github.com/emersion/go-webdav"
	"github.com/emersion/go-webdav/carddav"
	"github.com/mjl-/bstore"

	"github.com/mjl-/mox/davauth"
	"github.com/mjl-/mox/mlog"
	"github.com/mjl-/mox/store"
)

// NewServer returns a handler for CardDAV requests below path, which ends with
// a slash, signing clients in as davauth.Server does.
func NewServer(path string, forwarded bool) http.Handler {
	return davauth.Server{
		Protocol:  "carddav",
		Path:      path,
		Forwarded: forwarded,
		Handler: func(log mlog.Log, acc *store.Account, principal string) http.Handler {
			b := &backend{acc: acc, log: log, principal: principal}
			return &carddav.Handler{Backend: b, Prefix: strings.TrimSuffix(path, "/")}
		},
	}
}

// backend implements go-webdav's carddav.Backend, with its optional sync and
// update interfaces, on one signed-in account.
type backend struct {
	acc       *store.Account
	log       mlog.Log
	principal string
}

var (
	_ carddav.Backend            = (*backend)(nil)
	_ carddav.SyncBackend        = (*backend)(nil)
	_ carddav.AddressBookUpdater = (*backend)(nil)
)

func (b *backend) home() string {
	return b.principal + "contacts/"
}

func notFound(err error) error {
	return webdav.NewHTTPError(http.StatusNotFound, err)
}

// splitPath returns the address book and object names in a path below the
// home. The object name is empty for an address book path.
func (b *backend) splitPath(p string) (book, obj string, err error) {
	rest, ok := strings.CutPrefix(p, b.home())
	if !ok {
		return "", "", notFound(fmt.Errorf("path %q not below address book home", p))
	}
	parts := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	if len(parts) > 2 || parts[0] == "" {
		return "", "", notFound(fmt.Errorf("bad path %q", p))
	}
	book, err = url.PathUnescape(parts[0])
	if err != nil {
		return "", "", notFound(err)
	}
	if len(parts) == 2 {
		obj, err = url.PathUnescape(parts[1])
		if err != nil {
			return "", "", notFound(err)
		}
	}
	return book, obj, nil
}

const syncTokenPrefix = "urn:x-mox:carddav:sync:"

// syncToken is an address book's sync token for a modseq. RFC 6578 asks for a URI.
func syncToken(modseq int64) string {
	return syncTokenPrefix + strconv.FormatInt(modseq, 10)
}

func parseSyncToken(token string) (int64, error) {
	if token == "" {
		return 0, nil
	}
	s, ok := strings.CutPrefix(token, syncTokenPrefix)
	if !ok {
		return 0, carddav.ErrInvalidSyncToken
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, carddav.ErrInvalidSyncToken
	}
	return n, nil
}

func (b *backend) addressBook(ab store.AddressBook) carddav.AddressBook {
	name := ab.DisplayName
	if name == "" {
		name = ab.Href
	}
	return carddav.AddressBook{
		Path:            b.home() + url.PathEscape(ab.Href) + "/",
		Name:            name,
		Description:     ab.Description,
		MaxResourceSize: store.ContactMaxObjectSize,
		SyncToken:       syncToken(ab.ModSeq),
	}
}

func (b *backend) object(bookPath string, o store.ContactObject) (carddav.AddressObject, error) {
	card, err := vcard.NewDecoder(strings.NewReader(o.Data)).Decode()
	if err != nil {
		return carddav.AddressObject{}, fmt.Errorf("parsing stored contact %s: %v", o.Href, err)
	}
	return carddav.AddressObject{
		Path:          bookPath + url.PathEscape(o.Href),
		ModTime:       o.Modified,
		ContentLength: int64(len(o.Data)),
		ETag:          o.ETag,
		Card:          card,
	}, nil
}

func (b *backend) CurrentUserPrincipal(ctx context.Context) (string, error) {
	return b.principal, nil
}

func (b *backend) AddressBookHomeSetPath(ctx context.Context) (string, error) {
	return b.home(), nil
}

// DefaultAddressBookHref and DefaultAddressBookName name the one address book of an account.
const (
	DefaultAddressBookHref = "default"
	DefaultAddressBookName = "Contacts"
)

func (b *backend) ListAddressBooks(ctx context.Context) (l []carddav.AddressBook, rerr error) {
	var abs []store.AddressBook
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) (err error) {
		abs, err = store.AddressBookList(tx)
		return err
	})
	if rerr == nil && len(abs) == 0 {
		// Listing is frequent, so the write is taken only when there is nothing yet; the
		// list is read again inside it, as another client may have made one meanwhile.
		rerr = b.acc.DB.Write(ctx, func(tx *bstore.Tx) (err error) {
			if abs, err = store.AddressBookList(tx); err != nil || len(abs) > 0 {
				return err
			}
			ab := store.AddressBook{Href: DefaultAddressBookHref, DisplayName: DefaultAddressBookName}
			if err := store.AddressBookCreate(tx, &ab); err != nil {
				return fmt.Errorf("creating default address book: %v", err)
			}
			abs = []store.AddressBook{ab}
			return nil
		})
	}
	for _, ab := range abs {
		l = append(l, b.addressBook(ab))
	}
	return
}

func (b *backend) getAddressBook(tx *bstore.Tx, p string) (store.AddressBook, error) {
	href, obj, err := b.splitPath(p)
	if err != nil {
		return store.AddressBook{}, err
	}
	if obj != "" {
		return store.AddressBook{}, notFound(fmt.Errorf("not an address book: %q", p))
	}
	ab, err := store.AddressBookGet(tx, href)
	if err == store.ErrAddressBookNotFound {
		return ab, notFound(err)
	}
	return ab, err
}

func (b *backend) GetAddressBook(ctx context.Context, p string) (ab *carddav.AddressBook, rerr error) {
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		v, err := b.getAddressBook(tx, p)
		if err == nil {
			x := b.addressBook(v)
			ab = &x
		}
		return err
	})
	return
}

// CreateAddressBook refuses: an account has one address book.
func (b *backend) CreateAddressBook(ctx context.Context, ab *carddav.AddressBook) error {
	return webdav.NewHTTPError(http.StatusForbidden, fmt.Errorf("an account has one address book"))
}

// DeleteAddressBook refuses: deleting the one address book would delete every contact.
func (b *backend) DeleteAddressBook(ctx context.Context, p string) error {
	return webdav.NewHTTPError(http.StatusForbidden, fmt.Errorf("the address book cannot be deleted"))
}

func (b *backend) UpdateAddressBook(ctx context.Context, ab *carddav.AddressBook) error {
	return b.acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		v, err := b.getAddressBook(tx, ab.Path)
		if err != nil {
			return err
		}
		return store.AddressBookUpdate(tx, v.Href, ab.Name, ab.Description)
	})
}

// bookPath returns the path of the address book holding the object at p.
func bookPath(p string) string {
	return p[:strings.LastIndex(strings.TrimSuffix(p, "/"), "/")+1]
}

// getObject returns the address book and the object name at p.
func (b *backend) getObject(tx *bstore.Tx, p string) (store.AddressBook, string, error) {
	ab, err := b.getAddressBook(tx, bookPath(p))
	if err != nil {
		return ab, "", err
	}
	_, obj, err := b.splitPath(p)
	if err == nil && obj == "" {
		err = notFound(fmt.Errorf("not a contact: %q", p))
	}
	return ab, obj, err
}

func (b *backend) GetAddressObject(ctx context.Context, p string, req *carddav.AddressDataRequest) (ao *carddav.AddressObject, rerr error) {
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		ab, obj, err := b.getObject(tx, p)
		if err != nil {
			return err
		}
		o, err := store.ContactObjectGet(tx, ab.ID, obj)
		if err == store.ErrContactNotFound {
			return notFound(err)
		} else if err != nil {
			return err
		}
		v, err := b.object(bookPath(p), o)
		ao = &v
		return err
	})
	return
}

func (b *backend) ListAddressObjects(ctx context.Context, p string, req *carddav.AddressDataRequest) (l []carddav.AddressObject, rerr error) {
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		ab, err := b.getAddressBook(tx, p)
		if err != nil {
			return err
		}
		objs, err := store.ContactObjectList(tx, ab.ID)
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

func (b *backend) QueryAddressObjects(ctx context.Context, p string, query *carddav.AddressBookQuery) ([]carddav.AddressObject, error) {
	l, err := b.ListAddressObjects(ctx, p, &query.DataRequest)
	if err != nil {
		return nil, err
	}
	return carddav.Filter(query, l)
}

func preconditionFailed(format string, args ...any) error {
	return webdav.NewHTTPError(http.StatusPreconditionFailed, fmt.Errorf(format, args...))
}

func (b *backend) PutAddressObject(ctx context.Context, p string, card vcard.Card, opts *carddav.PutAddressObjectOptions) (ao *carddav.AddressObject, rerr error) {
	uid := card.Value(vcard.FieldUID)
	if uid == "" {
		return nil, carddav.NewPreconditionError(carddav.PreconditionValidAddressData)
	}
	var buf bytes.Buffer
	if err := vcard.NewEncoder(&buf).Encode(card); err != nil {
		return nil, carddav.NewPreconditionError(carddav.PreconditionValidAddressData)
	}
	data := buf.String()
	if len(data) > store.ContactMaxObjectSize {
		return nil, carddav.NewPreconditionError(carddav.PreconditionMaxResourceSize)
	}

	rerr = b.acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		ab, obj, err := b.getObject(tx, p)
		if err != nil {
			return err
		}

		existing, err := store.ContactObjectGet(tx, ab.ID, obj)
		exists := err == nil
		if err != nil && err != store.ErrContactNotFound {
			return err
		}
		if opts.IfNoneMatch.IsSet() {
			if opts.IfNoneMatch.IsWildcard() && exists {
				return preconditionFailed("contact exists")
			} else if !opts.IfNoneMatch.IsWildcard() && exists {
				if ok, err := opts.IfNoneMatch.MatchETag(existing.ETag); err != nil || ok {
					return preconditionFailed("etag matches")
				}
			}
		}
		if opts.IfMatch.IsSet() {
			if !exists {
				return preconditionFailed("contact does not exist")
			} else if !opts.IfMatch.IsWildcard() {
				if ok, err := opts.IfMatch.MatchETag(existing.ETag); err != nil || !ok {
					return preconditionFailed("etag does not match")
				}
			}
		}

		o, _, err := store.ContactObjectPut(tx, ab.ID, obj, uid, data)
		switch err {
		case nil:
		case store.ErrContactUIDConflict:
			return carddav.NewPreconditionError(carddav.PreconditionNoUIDConflict)
		case store.ErrCalendarBadHref:
			return webdav.NewHTTPError(http.StatusForbidden, err)
		case store.ErrContactTooLarge:
			return carddav.NewPreconditionError(carddav.PreconditionMaxResourceSize)
		default:
			return err
		}
		ao = &carddav.AddressObject{
			Path:          p,
			ModTime:       o.Modified,
			ContentLength: int64(len(o.Data)),
			ETag:          o.ETag,
			Card:          card,
		}
		return nil
	})
	return
}

func (b *backend) DeleteAddressObject(ctx context.Context, p string) error {
	return b.acc.DB.Write(ctx, func(tx *bstore.Tx) error {
		ab, obj, err := b.getObject(tx, p)
		if err != nil {
			return err
		}
		err = store.ContactObjectDelete(tx, ab.ID, obj)
		if err == store.ErrContactNotFound {
			return notFound(err)
		}
		return err
	})
}

func (b *backend) SyncAddressBook(ctx context.Context, p string, query *carddav.SyncQuery) (resp *carddav.SyncResponse, rerr error) {
	modseq, err := parseSyncToken(query.SyncToken)
	if err != nil {
		return nil, err
	}
	rerr = b.acc.DB.Read(ctx, func(tx *bstore.Tx) error {
		ab, err := b.getAddressBook(tx, p)
		if err != nil {
			return err
		}
		changed, deleted, current, err := store.ContactChanges(tx, ab.ID, modseq)
		if err == store.ErrContactSyncToken {
			return carddav.ErrInvalidSyncToken
		} else if err != nil {
			return err
		}
		resp = &carddav.SyncResponse{SyncToken: syncToken(current)}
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

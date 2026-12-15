package carddav

import (
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"strings"

	"github.com/emersion/go-webdav/internal"
)

// SyncBackend is implemented by backends that support the sync-collection
// REPORT (RFC 6578) on address books. Phones and desktop clients use it to
// fetch only what changed since their last sync.
//
// SyncAddressBook returns the objects changed and the paths deleted since
// query.SyncToken, or every object when the token is empty, together with the
// token for the next sync. It returns ErrInvalidSyncToken for a token it
// doesn't know or no longer keeps changes for.
type SyncBackend interface {
	SyncAddressBook(ctx context.Context, path string, query *SyncQuery) (*SyncResponse, error)
}

// AddressBookUpdater is implemented by backends that let clients change an
// address book's name and description (PROPPATCH).
type AddressBookUpdater interface {
	UpdateAddressBook(ctx context.Context, addressBook *AddressBook) error
}

// ErrInvalidSyncToken is returned by SyncBackend.SyncAddressBook for a sync
// token it can't continue from. Clients then start a full sync.
var ErrInvalidSyncToken = errors.New("carddav: invalid sync token")

var (
	syncCollectionName = xml.Name{Space: "DAV:", Local: "sync-collection"}
	syncTokenName      = xml.Name{Space: "DAV:", Local: "sync-token"}
	supportedReportSet = xml.Name{Space: "DAV:", Local: "supported-report-set"}
	getCTagName        = xml.Name{Space: "http://calendarserver.org/ns/", Local: "getctag"}
	validSyncTokenName = xml.Name{Space: "DAV:", Local: "valid-sync-token"}
)

// https://tools.ietf.org/html/rfc6578#section-6.2
type syncTokenProp struct {
	XMLName xml.Name `xml:"DAV: sync-token"`
	Token   string   `xml:",chardata"`
}

// getctag is not defined by any RFC. It comes from the calendarserver.org
// namespace, and clients that predate sync-collection poll it to learn that an
// address book changed.
type getCTag struct {
	XMLName xml.Name `xml:"http://calendarserver.org/ns/ getctag"`
	CTag    string   `xml:",chardata"`
}

// https://tools.ietf.org/html/rfc3253#section-3.1.5
type supportedReportSetProp struct {
	XMLName xml.Name          `xml:"DAV: supported-report-set"`
	Reports []supportedReport `xml:"DAV: supported-report"`
}

type supportedReport struct {
	Report reportName `xml:"DAV: report"`
}

type reportName struct {
	Raw internal.RawXMLValue `xml:",any"`
}

func (h *Handler) newBackend() *backend {
	return &backend{Backend: h.Backend, Prefix: strings.TrimSuffix(h.Prefix, "/")}
}

func (h *Handler) handleSyncCollection(r *http.Request, w http.ResponseWriter, sync *internal.SyncCollectionQuery) error {
	syncBackend, ok := h.Backend.(SyncBackend)
	if !ok {
		return internal.HTTPErrorf(http.StatusForbidden, "carddav: sync-collection is not supported")
	}
	b := h.newBackend()
	if b.resourceTypeAtPath(r.URL.Path) != resourceTypeAddressBook {
		return internal.HTTPErrorf(http.StatusForbidden, "carddav: sync-collection is only supported on address books")
	}
	// Address books hold no collections, so only sync-level 1 makes sense.
	if sync.SyncLevel != "1" {
		return internal.HTTPErrorf(http.StatusForbidden, "carddav: only sync-level 1 is supported")
	}

	query := SyncQuery{SyncToken: sync.SyncToken}
	if sync.Limit != nil {
		query.Limit = int(sync.Limit.NResults)
	}
	if sync.Prop != nil {
		var addressData addressDataReq
		if err := sync.Prop.Decode(&addressData); err == nil {
			req, err := decodeAddressDataReq(&addressData)
			if err != nil {
				return err
			}
			query.DataRequest = *req
		} else if !internal.IsNotFound(err) {
			return err
		}
	}

	resp, err := syncBackend.SyncAddressBook(r.Context(), r.URL.Path, &query)
	if errors.Is(err, ErrInvalidSyncToken) {
		return &internal.HTTPError{
			Code: http.StatusForbidden,
			Err:  &internal.Error{Raw: []internal.RawXMLValue{*internal.NewRawXMLElement(validSyncTokenName, nil, nil)}},
		}
	} else if err != nil {
		return err
	}

	propfind := internal.PropFind{Prop: sync.Prop}
	if propfind.Prop == nil {
		propfind.Prop = &internal.Prop{Raw: []internal.RawXMLValue{*internal.NewRawXMLElement(internal.GetETagName, nil, nil)}}
	}
	var resps []internal.Response
	for i := range resp.Updated {
		r, err := b.propFindAddressObject(r.Context(), &propfind, &resp.Updated[i])
		if err != nil {
			return err
		}
		resps = append(resps, *r)
	}
	for _, p := range resp.Deleted {
		resps = append(resps, internal.Response{
			Hrefs:  []internal.Href{{Path: p}},
			Status: &internal.Status{Code: http.StatusNotFound},
		})
	}
	ms := internal.NewMultiStatus(resps...)
	ms.SyncToken = resp.SyncToken
	return internal.ServeMultiStatus(w, ms)
}

// syncProps adds what an address book reports about syncing: the reports it
// supports and, when the backend gives one, its sync token, also as getctag.
func (b *backend) syncProps(ab *AddressBook, props map[xml.Name]internal.PropFindFunc) {
	reports := []xml.Name{addressBookQueryName, addressBookMultigetName}
	if _, ok := b.Backend.(SyncBackend); ok {
		reports = append(reports, syncCollectionName)
	}
	set := supportedReportSetProp{}
	for _, name := range reports {
		set.Reports = append(set.Reports, supportedReport{Report: reportName{Raw: *internal.NewRawXMLElement(name, nil, nil)}})
	}
	props[supportedReportSet] = internal.PropFindValue(&set)
	if ab.SyncToken != "" {
		props[syncTokenName] = internal.PropFindValue(&syncTokenProp{Token: ab.SyncToken})
		props[getCTagName] = internal.PropFindValue(&getCTag{CTag: ab.SyncToken})
	}
}

// propPatchAddressBook changes an address book's name and description. As
// RFC 4918 section 9.2 asks, it changes all or nothing: when one property
// can't be set, the others fail with 424.
func (b *backend) propPatchAddressBook(r *http.Request, update *internal.PropertyUpdate, updater AddressBookUpdater) (*internal.Response, error) {
	ab, err := b.Backend.GetAddressBook(r.Context(), r.URL.Path)
	if err != nil {
		return nil, err
	}
	settable := map[xml.Name]bool{internal.DisplayNameName: true, addressBookDescriptionName: true}

	var names []xml.Name
	forbidden := false
	for _, set := range update.Set {
		for _, raw := range set.Prop.Raw {
			if name, ok := raw.XMLName(); ok {
				names = append(names, name)
				forbidden = forbidden || !settable[name]
			}
		}
		var name internal.DisplayName
		if err := set.Prop.Decode(&name); err == nil {
			ab.Name = name.Name
		} else if !internal.IsNotFound(err) {
			return nil, internal.HTTPErrorf(http.StatusBadRequest, "carddav: error parsing propertyupdate: %v", err)
		}
		var desc addressbookDescription
		if err := set.Prop.Decode(&desc); err == nil {
			ab.Description = desc.Description
		} else if !internal.IsNotFound(err) {
			return nil, internal.HTTPErrorf(http.StatusBadRequest, "carddav: error parsing propertyupdate: %v", err)
		}
	}
	for _, remove := range update.Remove {
		for _, raw := range remove.Prop.Raw {
			name, ok := raw.XMLName()
			if !ok {
				continue
			}
			names = append(names, name)
			switch name {
			case internal.DisplayNameName:
				ab.Name = ""
			case addressBookDescriptionName:
				ab.Description = ""
			default:
				forbidden = true
			}
		}
	}
	if len(names) == 0 {
		return nil, internal.HTTPErrorf(http.StatusBadRequest, "carddav: request missing properties to update")
	}

	resp := internal.NewOKResponse(r.URL.Path)
	resp.Status = nil
	if !forbidden {
		if err := updater.UpdateAddressBook(r.Context(), ab); err != nil {
			return nil, err
		}
	}
	for _, name := range names {
		code := http.StatusOK
		if forbidden {
			code = http.StatusFailedDependency
			if !settable[name] {
				code = http.StatusForbidden
			}
		}
		if err := resp.EncodeProp(code, internal.NewRawXMLElement(name, nil, nil)); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

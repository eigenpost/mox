package caldav

import (
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"strings"

	"github.com/emersion/go-webdav/internal"
)

// SyncBackend is implemented by backends that support the sync-collection
// REPORT (RFC 6578) on calendars. Phones and desktop clients use it to fetch
// only what changed since their last sync.
//
// SyncCalendar returns the objects changed and the paths deleted since
// query.SyncToken, or every object when the token is empty, together with the
// token for the next sync. It returns ErrInvalidSyncToken for a token it
// doesn't know or no longer keeps changes for.
type SyncBackend interface {
	SyncCalendar(ctx context.Context, path string, query *SyncQuery) (*SyncResponse, error)
}

// CalendarUpdater is implemented by backends that let clients change a
// calendar's name, description and colour (PROPPATCH).
type CalendarUpdater interface {
	UpdateCalendar(ctx context.Context, calendar *Calendar) error
}

// CalendarDeleter is implemented by backends that let clients delete a whole
// calendar (DELETE on the calendar collection).
type CalendarDeleter interface {
	DeleteCalendar(ctx context.Context, path string) error
}

// ErrInvalidSyncToken is returned by SyncBackend.SyncCalendar for a sync
// token it can't continue from. Clients then start a full sync.
var ErrInvalidSyncToken = errors.New("caldav: invalid sync token")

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
// namespace, and clients that predate sync-collection poll it to learn that a
// calendar changed.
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

// https://tools.ietf.org/html/rfc4791#section-5.3.1.1
type mkcalendarReq struct {
	XMLName xml.Name      `xml:"urn:ietf:params:xml:ns:caldav mkcalendar"`
	Prop    internal.Prop `xml:"DAV: set>prop"`
}

// calendarFromProps fills cal from the properties a client sets when it makes
// or changes a calendar: its name, description, colour and place in the list.
func calendarFromProps(cal *Calendar, prop *internal.Prop) error {
	var name internal.DisplayName
	if err := prop.Decode(&name); err == nil {
		cal.Name = name.Name
	} else if !internal.IsNotFound(err) {
		return err
	}
	var desc calendarDescription
	if err := prop.Decode(&desc); err == nil {
		cal.Description = desc.Description
	} else if !internal.IsNotFound(err) {
		return err
	}
	var color calendarColor
	if err := prop.Decode(&color); err == nil {
		cal.Color = color.Color
	} else if !internal.IsNotFound(err) {
		return err
	}
	var order calendarOrder
	if err := prop.Decode(&order); err == nil {
		cal.Order = strings.TrimSpace(order.Order)
	} else if !internal.IsNotFound(err) {
		return err
	}
	return nil
}

func (h *Handler) newBackend() *backend {
	return &backend{Backend: h.Backend, Prefix: strings.TrimSuffix(h.Prefix, "/")}
}

func (h *Handler) handleMkcalendar(w http.ResponseWriter, r *http.Request) error {
	b := h.newBackend()
	if b.resourceTypeAtPath(r.URL.Path) != resourceTypeCalendar {
		return internal.HTTPErrorf(http.StatusForbidden, "caldav: calendar creation not allowed at given location")
	}
	cal := Calendar{Path: r.URL.Path}
	if !internal.IsRequestBodyEmpty(r) {
		var req mkcalendarReq
		if err := internal.DecodeXMLRequest(r, &req); err != nil {
			return err
		}
		if err := calendarFromProps(&cal, &req.Prop); err != nil {
			return internal.HTTPErrorf(http.StatusBadRequest, "caldav: error parsing mkcalendar request: %v", err)
		}
		// The components it will hold are fixed at creation (RFC 4791 section
		// 5.2.3): a task list asks for VTODO only, and a backend that stores events
		// alone refuses it with the supported-calendar-component precondition.
		var comps supportedCalendarComponentSet
		if err := req.Prop.Decode(&comps); err == nil {
			for _, c := range comps.Comp {
				cal.SupportedComponentSet = append(cal.SupportedComponentSet, c.Name)
			}
		} else if !internal.IsNotFound(err) {
			return internal.HTTPErrorf(http.StatusBadRequest, "caldav: error parsing mkcalendar request: %v", err)
		}
	}
	if err := h.Backend.CreateCalendar(r.Context(), &cal); err != nil {
		return err
	}
	w.WriteHeader(http.StatusCreated)
	return nil
}

func (h *Handler) handleSyncCollection(r *http.Request, w http.ResponseWriter, sync *internal.SyncCollectionQuery) error {
	syncBackend, ok := h.Backend.(SyncBackend)
	if !ok {
		return internal.HTTPErrorf(http.StatusForbidden, "caldav: sync-collection is not supported")
	}
	b := h.newBackend()
	if b.resourceTypeAtPath(r.URL.Path) != resourceTypeCalendar {
		return internal.HTTPErrorf(http.StatusForbidden, "caldav: sync-collection is only supported on calendars")
	}
	// Calendars hold no collections, so only sync-level 1 makes sense.
	if sync.SyncLevel != "1" {
		return internal.HTTPErrorf(http.StatusForbidden, "caldav: only sync-level 1 is supported")
	}

	query := SyncQuery{SyncToken: sync.SyncToken}
	if sync.Limit != nil {
		query.Limit = int(sync.Limit.NResults)
	}
	if sync.Prop != nil {
		var calendarData calendarDataReq
		if err := sync.Prop.Decode(&calendarData); err == nil {
			req, err := decodeCalendarDataReq(&calendarData)
			if err != nil {
				return err
			}
			query.CompRequest = *req
		} else if !internal.IsNotFound(err) {
			return err
		}
	}

	resp, err := syncBackend.SyncCalendar(r.Context(), r.URL.Path, &query)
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
		r, err := b.propFindCalendarObject(r.Context(), &propfind, &resp.Updated[i])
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

// syncProps adds what a calendar reports about syncing: the reports it
// supports and, when the backend gives one, its sync token, also as getctag.
func (b *backend) syncProps(cal *Calendar, props map[xml.Name]internal.PropFindFunc) {
	reports := []xml.Name{calendarQueryName, calendarMultigetName}
	if _, ok := b.Backend.(SyncBackend); ok {
		reports = append(reports, syncCollectionName)
	}
	set := supportedReportSetProp{}
	for _, name := range reports {
		set.Reports = append(set.Reports, supportedReport{Report: reportName{Raw: *internal.NewRawXMLElement(name, nil, nil)}})
	}
	props[supportedReportSet] = internal.PropFindValue(&set)
	if cal.SyncToken != "" {
		props[syncTokenName] = internal.PropFindValue(&syncTokenProp{Token: cal.SyncToken})
		props[getCTagName] = internal.PropFindValue(&getCTag{CTag: cal.SyncToken})
	}
}

// propPatchCalendar changes a calendar's name, description and colour. As
// RFC 4918 section 9.2 asks, it changes all or nothing: when one property
// can't be set, the others fail with 424.
func (b *backend) propPatchCalendar(r *http.Request, update *internal.PropertyUpdate, updater CalendarUpdater) (*internal.Response, error) {
	cal, err := b.Backend.GetCalendar(r.Context(), r.URL.Path)
	if err != nil {
		return nil, err
	}
	settable := map[xml.Name]bool{internal.DisplayNameName: true, calendarDescriptionName: true, calendarColorName: true, calendarOrderName: true}

	var names []xml.Name
	forbidden := false
	for _, set := range update.Set {
		for _, raw := range set.Prop.Raw {
			if name, ok := raw.XMLName(); ok {
				names = append(names, name)
				forbidden = forbidden || !settable[name]
			}
		}
		if err := calendarFromProps(cal, &set.Prop); err != nil {
			return nil, internal.HTTPErrorf(http.StatusBadRequest, "caldav: error parsing propertyupdate: %v", err)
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
				cal.Name = ""
			case calendarDescriptionName:
				cal.Description = ""
			case calendarColorName:
				cal.Color = ""
			case calendarOrderName:
				cal.Order = ""
			default:
				forbidden = true
			}
		}
	}
	if len(names) == 0 {
		return nil, internal.HTTPErrorf(http.StatusBadRequest, "caldav: request missing properties to update")
	}

	resp := internal.NewOKResponse(r.URL.Path)
	resp.Status = nil
	if !forbidden {
		if err := updater.UpdateCalendar(r.Context(), cal); err != nil {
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

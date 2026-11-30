package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/presets"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

func (s *AdminServer) handleLists(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		lists, err := s.store.ListLists()
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if lists == nil {
			lists = []store.ListRow{}
		}
		jsonOK(w, lists)
	case http.MethodPost:
		var l store.ListRow
		if err := json.NewDecoder(r.Body).Decode(&l); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		l.Name = strings.TrimSpace(l.Name)
		l.UplinkName = strings.TrimSpace(l.UplinkName)
		if err := checkName(l.Name); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.checkListRow(&l); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		id, err := s.store.CreateList(&l)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.notifyChange()
		jsonOK(w, map[string]int64{"id": id})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) handleListByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/lists/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		jsonError(w, "invalid id", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodPut:
		var l store.ListRow
		if err := json.NewDecoder(r.Body).Decode(&l); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		l.ID = id
		l.Name = strings.TrimSpace(l.Name)
		if err := checkName(l.Name); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.checkListRow(&l); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.store.UpdateList(&l); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.notifyChange()
		jsonOK(w, map[string]string{"status": "updated"})
	case http.MethodDelete:
		if err := s.store.DeleteList(id); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.notifyChange()
		jsonOK(w, map[string]string{"status": "deleted"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// checkListRow rejects patterns that can never match (pasted URLs, ports)
// and targets that do not exist, so the UI can show why right away.
func (s *AdminServer) checkListRow(l *store.ListRow) error {
	l.UplinkName = strings.TrimSpace(l.UplinkName)
	if l.UplinkName == "" {
		return fmt.Errorf("uplink_name is required")
	}
	known := s.knownUplinks()
	if !known[l.UplinkName] {
		return fmt.Errorf("unknown uplink %q", l.UplinkName)
	}
	for i, d := range l.Domains {
		l.Domains[i] = strings.TrimSpace(d)
		if err := config.ValidDomainPattern(l.Domains[i]); err != nil {
			return err
		}
	}
	l.Template = strings.TrimSpace(l.Template)
	if l.Template != "" && l.Template != "-" && !validTemplateID.MatchString(l.Template) {
		return fmt.Errorf("invalid template %q", l.Template)
	}
	for i, k := range l.Services {
		l.Services[i] = strings.TrimSpace(k)
		if !config.ServiceKeyRe.MatchString(l.Services[i]) {
			return fmt.Errorf("service %q must look like template/service (e.g. streaming/netflix)", k)
		}
	}
	for p, up := range l.Overrides {
		if !config.ServiceKeyRe.MatchString(p) {
			if err := config.ValidDomainPattern(p); err != nil {
				return err
			}
		}
		if !known[up] {
			return fmt.Errorf("unknown uplink %q", up)
		}
	}
	return nil
}

// knownUplinks are the names a list or rule may point at.
func (s *AdminServer) knownUplinks() map[string]bool {
	known := map[string]bool{config.DirectUplink: true}
	if rows, err := s.store.ListUplinks(); err == nil {
		for _, u := range rows {
			known[u.Name] = true
		}
	}
	if s.uplinks != nil {
		for _, u := range s.uplinks.Snapshot() {
			known[u.Name()] = true
		}
	}
	return known
}

var validTemplateID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// templatesStatus is where the templates in use come from.
func (s *AdminServer) templatesStatus() presets.Status {
	if s.templates != nil {
		return s.templates.Status()
	}
	c := presets.Current()
	n := 0
	for _, t := range c.Templates {
		n += len(t.Services)
	}
	return presets.Status{Source: c.Source, Version: c.Version, FetchedAt: c.FetchedAt, Templates: len(c.Templates), Services: n}
}

// handleTemplates: GET /api/templates/split-dns – the Split DNS templates in
// use (from the central repository, its cache or the built-in copy).
func (s *AdminServer) handleTemplates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	al := presets.Current().Aliases
	if al == nil {
		al = map[string][]string{}
	}
	jsonOK(w, map[string]any{"status": s.templatesStatus(), "templates": presets.All(), "aliases": al})
}

// handleTemplatesRefresh: POST – fetch the central repository now.
func (s *AdminServer) handleTemplatesRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.templates == nil {
		jsonError(w, "template download is disabled", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	changed, err := s.templates.Refresh(ctx)
	if err != nil {
		jsonError(w, "refresh failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	jsonOK(w, map[string]any{"changed": changed, "status": s.templatesStatus()})
}

package server

import (
	"errors"
	"net/http"
	"net/url"
	"slices"

	"auth-server/internal/agents"
	"auth-server/internal/audit"
	"auth-server/internal/directory"
	"auth-server/internal/identity"
)

const (
	adminTenantLimit = 200
	adminAuditLimit  = 100
	tenantAuditLimit = 30
	tenantGrantLimit = 50
	adminUserLimit   = 200
)

// This service has no admin screens. Tenant admins work in workbench, and
// platform admins in the platform console, t10-console, and both call
// the JSON routes here with the person's own token, so every check stays in
// this service. /admin only points the way, for old links and the account page.

// adminHomes says where a signed-in person administers anything. An empty
// value means they have no such role, or this deployment has no such client.
func (s *Server) adminHomes(r *http.Request, p identity.Principal) (console, workbench string, err error) {
	platform, err := s.Directory.IsPlatformAdmin(r.Context(), p.UserID)
	if err != nil {
		return "", "", err
	}
	platform = platform && p.PartnerID == ""
	if platform {
		console = s.ConsoleURL
	}
	tenants, err := s.Directory.ListUserTenants(r.Context(), p.UserID)
	if err != nil {
		return "", "", err
	}
	for _, t := range tenants {
		if t.Role == directory.RoleAdmin && s.WorkbenchURL != "" {
			workbench = s.WorkbenchURL + "/admin"
			break
		}
	}
	return console, workbench, nil
}

// homes are the places a signed-in person can go, from what this deployment has
// and what they belong to. Both apps' switchers and the front door show this one
// list. It's only for showing links: each place checks every call itself.
type homes struct {
	Workbench *homeWorkbench `json:"workbench,omitempty"`
	Console   *homeLink      `json:"console,omitempty"`
	Account   homeLink       `json:"account"`
}

type homeWorkbench struct {
	Tenants []homeTenant `json:"tenants"`
}

type homeTenant struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
	URL  string `json:"url"`
	// Apps are the modules this person can use in this tenant that offer themselves
	// as a place. The labels come in both languages, because workbench keeps its own.
	Apps []homeApp `json:"apps"`
	// Start is where this person starts in this tenant after signing in.
	Start homeStart `json:"start"`
}

type homeApp struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	LabelZH       string `json:"label_zh"`
	Description   string `json:"description"`
	DescriptionZH string `json:"description_zh"`
	URL           string `json:"url"`
}

type homeLink struct {
	URL string `json:"url"`
}

func (s *Server) homesOf(r *http.Request, p identity.Principal) (homes, error) {
	found := homes{Account: homeLink{URL: s.PublicURL + accountPath}}
	platform, err := s.Directory.IsPlatformAdmin(r.Context(), p.UserID)
	if err != nil {
		return homes{}, err
	}
	platform = platform && p.PartnerID == ""
	if platform && s.ConsoleURL != "" {
		found.Console = &homeLink{URL: s.ConsoleURL}
	}
	tenants, err := s.Directory.ListUserTenants(r.Context(), p.UserID)
	if err != nil {
		return homes{}, err
	}
	if s.WorkbenchURL != "" && len(tenants) > 0 {
		own, err := s.Identity.StartApp(r.Context(), p.UserID)
		if err != nil {
			return homes{}, err
		}
		found.Workbench = &homeWorkbench{Tenants: make([]homeTenant, 0, len(tenants))}
		for _, t := range tenants {
			apps, err := s.appsIn(r, t.ID, p.UserID, t.Role == directory.RoleAdmin)
			if err != nil {
				return homes{}, err
			}
			home := homeTenant{ID: t.ID, Name: t.Name, Role: t.Role, URL: s.tenantURL(t.ID), Apps: apps}
			home.Start = startIn(home.URL, apps, own, t.StartApp, s.DefaultApp)
			found.Workbench.Tenants = append(found.Workbench.Tenants, home)
		}
	}
	return found, nil
}

// appsIn reads each tenant's own roles, so a role elsewhere never shows here.
func (s *Server) appsIn(r *http.Request, tenant, user string, tenantAdmin bool) ([]homeApp, error) {
	apps := []homeApp{}
	if s.Roles == nil {
		return apps, nil
	}
	modules, _, err := s.Roles.Access(r.Context(), tenant, user, tenantAdmin)
	if err != nil {
		return nil, err
	}
	for _, id := range modules {
		if m, ok := s.Roles.Catalog().Module(id); ok && m.App != nil {
			address := s.tenantURL(tenant) + m.App.Path
			if own, ok := s.AppURLs[m.ID]; ok {
				address = own + "/t/" + url.PathEscape(tenant) + "/"
			}
			apps = append(apps, homeApp{ID: m.ID, Label: m.App.Label, LabelZH: m.App.LabelZH, Description: m.App.Description, DescriptionZH: m.App.DescriptionZH, URL: address})
		}
	}
	return apps, nil
}

func (s *Server) tenantURL(tenant string) string {
	return s.WorkbenchURL + "/t/" + url.PathEscape(tenant) + "/"
}

func (s *Server) handleMyHomes(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	found, err := s.homesOf(r, p)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, found)
}

// handleFrontDoor is where sign-in goes when nobody asked for anywhere else. It
// settles a tenant (the browser's remembered one, else the only one) and goes to
// the person's start place there. The chooser shows when nothing settles, or when
// asked for with ?choose=1. An app opened directly never comes through here.
func (s *Server) handleFrontDoor(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	// A deployment with no apps to send anyone to, such as a harness tested alone.
	if s.WorkbenchURL == "" && s.ConsoleURL == "" {
		http.Redirect(w, r, accountPath, http.StatusSeeOther)
		return
	}
	found, err := s.homesOf(r, p)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	var tenants []homeTenant
	if found.Workbench != nil {
		tenants = found.Workbench.Tenants
	}
	choose := r.URL.Query().Get("choose") != ""
	if !choose {
		if t, ok := s.settledTenant(r, p, tenants); ok {
			http.Redirect(w, r, t.Start.URL, http.StatusSeeOther)
			return
		}
	}
	switch {
	case len(tenants) == 0 && found.Console != nil && !choose:
		http.Redirect(w, r, found.Console.URL, http.StatusSeeOther)
	case len(tenants) == 0:
		render(w, r, http.StatusOK, "no_places", pageData{Title: "You're not in a tenant yet", Here: "/"})
	default:
		data := pageData{Title: "Where to?", Here: "/", Choices: choicesFrom(tenants, requestLang(r))}
		data.HasApps = slices.ContainsFunc(tenants, func(t homeTenant) bool { return len(t.Apps) > 0 })
		if found.Console != nil {
			data.ConsoleURL = found.Console.URL
		}
		render(w, r, http.StatusOK, "front_door", data)
	}
}

// settledTenant is the tenant the front door goes to without asking: the one this
// browser last opened, if the person can still use it, else their only one.
func (s *Server) settledTenant(r *http.Request, p identity.Principal, tenants []homeTenant) (homeTenant, bool) {
	if len(tenants) == 1 {
		return tenants[0], true
	}
	if len(tenants) == 0 {
		return homeTenant{}, false
	}
	mine, err := s.Directory.ListUserTenants(r.Context(), p.UserID)
	if err != nil {
		return homeTenant{}, false
	}
	last := lastTenant(r, mine, p.MFA)
	for _, t := range tenants {
		if t.ID == last {
			return t, true
		}
	}
	return homeTenant{}, false
}

func choicesFrom(tenants []homeTenant, lang string) []tenantChoice {
	choices := make([]tenantChoice, 0, len(tenants))
	for _, t := range tenants {
		choice := tenantChoice{Name: t.Name, Role: t.Role, Href: t.URL}
		for _, a := range t.Apps {
			app := appChoice{Name: a.Label, Description: a.Description, Href: a.URL}
			if lang == langZH {
				app.Name, app.Description = a.LabelZH, a.DescriptionZH
			}
			choice.Apps = append(choice.Apps, app)
		}
		choices = append(choices, choice)
	}
	return choices
}

// handleAdmin sends someone with one place to go straight there, and shows
// both when they hold both roles.
func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	console, workbench, err := s.adminHomes(r, p)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	switch {
	case console != "" && workbench != "":
		render(w, r, http.StatusOK, "admin_moved", pageData{Title: "Administration", ConsoleURL: console, OrgURL: workbench})
	case console != "":
		http.Redirect(w, r, console, http.StatusSeeOther)
	case workbench != "":
		http.Redirect(w, r, workbench, http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

// grantView is a grant as an admin screen shows it.
type grantView struct {
	agents.Grant
	// Who is the user's first sign-in name.
	Who     string `json:"who"`
	Running bool   `json:"running"`
}

// handleTenantGrants pages through a tenant's grants, running ones first. A
// page's "next" goes back as ?after= for the one after it.
func (s *Server) handleTenantGrants(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	var after *agents.GrantCursor
	if raw := r.URL.Query().Get("after"); raw != "" {
		cursor, err := agents.ParseGrantCursor(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "after is not a cursor from this list")
			return
		}
		after = &cursor
	}
	page, err := s.Agents.ListTenantGrants(r.Context(), r.PathValue("id"), after, tenantGrantLimit)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	grants := make([]grantView, 0, len(page.Grants))
	for _, g := range page.Grants {
		grants = append(grants, grantView{Grant: g.Grant, Who: g.Who, Running: g.Running()})
	}
	body := map[string]any{"grants": grants, "valid": page.Valid}
	if page.Next != nil {
		body["next"] = page.Next.String()
	}
	writeJSON(w, http.StatusOK, body)
}

// handleTenantRevokeGrant stops a grant and everything under it. The tenant
// comes from the path the caller holds rights over, so another tenant's grant
// isn't found.
func (s *Server) handleTenantRevokeGrant(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	err := s.Agents.RevokeInTenant(r.Context(), audit.ActorUser(p.UserID), r.PathValue("id"), r.PathValue("grant"))
	switch {
	case errors.Is(err, agents.ErrGrantInvalid):
		writeError(w, http.StatusNotFound, "not_found", "no such agent grant in this tenant")
	case err != nil:
		writeInternal(w, r, err)
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
	}
}

func (s *Server) handleTenantAudit(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	s.writeAudit(w, r, audit.ScopeTenant(r.PathValue("id")), tenantAuditLimit)
}

func (s *Server) handlePlatformAudit(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	s.writeAudit(w, r, audit.ScopePlatform, adminAuditLimit)
}

func (s *Server) writeAudit(w http.ResponseWriter, r *http.Request, scope string, limit int) {
	records, err := audit.List(r.Context(), s.Pool, scope, limit)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": records})
}

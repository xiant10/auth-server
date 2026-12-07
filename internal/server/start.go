package server

import (
	"log/slog"
	"net/http"

	"auth-server/internal/identity"
	"auth-server/internal/roles"
)

// Where someone starts after signing in. A person's own choice wins over their
// tenant's, which wins over the deployment's AUTH_DEFAULT_APP, and Workbench is
// last. A choice counts only in a tenant where the person can use that app, so a
// business role that hides an app hides it as a start too. A link to a page always
// wins: this decides only for someone who asked for nowhere in particular.

// homeStart is a tenant's start place in homes.
type homeStart struct {
	// App is a module ID, or "workbench".
	App string `json:"app"`
	URL string `json:"url"`
}

// validStartApp reports whether id may be saved as a start app.
func (s *Server) validStartApp(id string) bool {
	if s.Roles == nil {
		return id == "" || id == roles.StartWorkbench
	}
	return s.Roles.Catalog().ValidStartApp(id)
}

// startIn picks the start place in one tenant from the choices, in order. apps
// are the apps the person can use there.
func startIn(tenantURL string, apps []homeApp, choices ...string) homeStart {
	for _, choice := range choices {
		if choice == roles.StartWorkbench {
			break
		}
		for _, a := range apps {
			if a.ID == choice {
				return homeStart{App: a.ID, URL: a.URL}
			}
		}
	}
	return homeStart{App: roles.StartWorkbench, URL: tenantURL}
}

// defaultStart is the deployment's start app as screens show it.
func (s *Server) defaultStart() string {
	if s.DefaultApp == "" {
		return roles.StartWorkbench
	}
	return s.DefaultApp
}

// startURL is where someone starts in one tenant, or that tenant's Workbench if
// their places can't be read: landing there is never wrong, only less helpful.
func (s *Server) startURL(r *http.Request, p identity.Principal, tenant string) string {
	found, err := s.homesOf(r, p)
	if err == nil && found.Workbench != nil {
		for _, t := range found.Workbench.Tenants {
			if t.ID == tenant {
				return t.Start.URL
			}
		}
	}
	if err != nil {
		slog.WarnContext(r.Context(), "start place unread; landing in Workbench", "error", err)
	}
	return s.tenantURL(tenant)
}

// startOption is one app a person can choose to start in, on the account page.
type startOption struct{ ID, Name string }

// startOptions are the apps someone has in any tenant, once each. A choice
// applies in every tenant where they can use it.
func startOptions(found homes, lang string) []startOption {
	var out []startOption
	if found.Workbench == nil {
		return out
	}
	seen := map[string]bool{}
	for _, t := range found.Workbench.Tenants {
		for _, a := range t.Apps {
			if seen[a.ID] {
				continue
			}
			seen[a.ID] = true
			name := a.Label
			if lang == langZH {
				name = a.LabelZH
			}
			out = append(out, startOption{ID: a.ID, Name: name})
		}
	}
	return out
}

// startApp is an app a tenant admin can make the tenant's start, in both
// languages because Workbench keeps its own.
type startApp struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	LabelZH string `json:"label_zh"`
}

// startApps are the deployment's apps, whoever can use them: a start that some
// members can't use is skipped for them.
func (s *Server) startApps() []startApp {
	out := []startApp{}
	if s.Roles == nil {
		return out
	}
	for _, m := range s.Roles.Catalog().Modules() {
		if m.App != nil {
			out = append(out, startApp{ID: m.ID, Label: m.App.Label, LabelZH: m.App.LabelZH})
		}
	}
	return out
}

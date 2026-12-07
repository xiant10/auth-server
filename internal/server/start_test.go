package server

import "testing"

func TestStartInTakesTheFirstUsableChoice(t *testing.T) {
	const wb = "http://wb.test/t/ten_acme/"
	crm := homeApp{ID: "crm", URL: "http://crm.test/t/ten_acme/"}
	deals := homeApp{ID: "deals", URL: "http://wb.test/t/ten_acme/deals"}
	cases := []struct {
		name                   string
		apps                   []homeApp
		person, tenant, deploy string
		want                   string
	}{
		{"deployment default", []homeApp{crm}, "", "", "crm", "crm"},
		{"tenant overrides the deployment", []homeApp{crm}, "", "workbench", "crm", "workbench"},
		{"tenant names an app", []homeApp{crm, deals}, "", "deals", "crm", "deals"},
		{"person overrides the tenant", []homeApp{crm}, "workbench", "crm", "", "workbench"},
		{"person names an app", []homeApp{crm, deals}, "deals", "crm", "", "deals"},
		{"an app the person can't use is skipped", []homeApp{deals}, "", "crm", "deals", "deals"},
		{"skipped down to workbench", nil, "crm", "crm", "crm", "workbench"},
		{"a removed module is skipped", []homeApp{crm}, "gone", "", "crm", "crm"},
		{"nothing set", []homeApp{crm}, "", "", "", "workbench"},
	}
	for _, c := range cases {
		got := startIn(wb, c.apps, c.person, c.tenant, c.deploy)
		if got.App != c.want {
			t.Errorf("%s: start %q, want %q", c.name, got.App, c.want)
		}
		if c.want == "workbench" && got.URL != wb {
			t.Errorf("%s: workbench URL %q", c.name, got.URL)
		}
		for _, a := range c.apps {
			if a.ID == c.want && got.URL != a.URL {
				t.Errorf("%s: URL %q, want %q", c.name, got.URL, a.URL)
			}
		}
	}
}

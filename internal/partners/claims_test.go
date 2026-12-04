package partners

import (
	"encoding/json"
	"testing"
)

func claims(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAPartnerThatCallsItsUserIDUID(t *testing.T) {
	m := ClaimMap{Subject: Field{Path: "data.uid"}, Email: Field{Path: "data.mail", Lowercase: true, Trim: true}}
	id, err := m.Identity(claims(t, `{"data":{"uid":"k-1001","mail":" Li@Kaidan.cn "}}`))
	if err != nil || id.Subject != "k-1001" || id.Email != "li@kaidan.cn" {
		t.Fatalf("%+v %v", id, err)
	}
}

func TestANumericSubjectReadsAsWritten(t *testing.T) {
	id, err := ClaimMap{Subject: Field{Path: "id"}}.Identity(claims(t, `{"id":12345678901234}`))
	if err != nil || id.Subject != "12345678901234" {
		t.Fatalf("%q %v", id.Subject, err)
	}
}

func TestNoSubject(t *testing.T) {
	_, err := ClaimMap{Subject: Field{Path: "data.uid"}}.Identity(claims(t, `{"data":{}}`))
	if ReasonOf(err) != ReasonNoSubject {
		t.Fatalf("got %v", err)
	}
}

func TestOverKeepsWhatThePartnerSet(t *testing.T) {
	defaults := ClaimMap{Subject: Field{Path: "sub"}, Email: Field{Path: "email"}}
	m := ClaimMap{Subject: Field{Path: "employee_id"}, Email: Field{Lowercase: true}}.Over(defaults)
	if m.Subject.Path != "employee_id" || m.Email.Path != "email" || !m.Email.Lowercase {
		t.Fatalf("%+v", m)
	}
}

func TestAMRAndFixedAMR(t *testing.T) {
	m := ClaimMap{Subject: Field{Path: "sub"}, AMR: Field{Path: "amr"}, FixedAMR: []string{"mfa"}}
	id, _ := m.Identity(claims(t, `{"sub":"a","amr":["pwd","otp"]}`))
	if !VouchedMFA(id.AMR) || len(id.AMR) != 2 {
		t.Fatalf("%v", id.AMR)
	}
	id, _ = m.Identity(claims(t, `{"sub":"a"}`))
	if len(id.AMR) != 1 || id.AMR[0] != "mfa" {
		t.Fatalf("fixed amr: %v", id.AMR)
	}
	if VouchedMFA([]string{"pwd"}) {
		t.Fatal("a password alone vouched for MFA")
	}
}

func TestAllowRules(t *testing.T) {
	allow := Allow{EmailDomains: []string{"kaidan.cn"}, Claims: map[string]string{"org": "sales"}}
	ok := Identity{Subject: "a", Email: "li@Kaidan.cn", Claims: map[string]any{"org": "sales"}}
	if !allow.Passes(ok) {
		t.Fatal("refused an allowed identity")
	}
	for name, id := range map[string]Identity{
		"other domain":  {Subject: "a", Email: "li@gmail.com", Claims: map[string]any{"org": "sales"}},
		"no email":      {Subject: "a", Claims: map[string]any{"org": "sales"}},
		"wrong claim":   {Subject: "a", Email: "li@kaidan.cn", Claims: map[string]any{"org": "ops"}},
		"lookalike dom": {Subject: "a", Email: "li@evilkaidan.cn", Claims: map[string]any{"org": "sales"}},
	} {
		if allow.Passes(id) {
			t.Errorf("%s passed", name)
		}
	}
}

func TestBadPathsAreRefused(t *testing.T) {
	for _, p := range []string{".a", "a.", "a..b"} {
		if err := (ClaimMap{Subject: Field{Path: p}}).Validate(); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestSecretsSealToTheirPartner(t *testing.T) {
	key := make([]byte, 32)
	sealed, err := seal(key, "prt_a", "secret", "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(key, "prt_a", "secret", sealed); err != nil || got != "s3cret" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := open(key, "prt_b", "secret", sealed); err == nil {
		t.Fatal("a sealed secret opened for another partner")
	}
}

package partners

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Field is where one identity field comes from in a partner's raw claims.
type Field struct {
	// Path is dotted, such as "data.user.id".
	Path      string `json:"path,omitempty"`
	Lowercase bool   `json:"lowercase,omitempty"`
	Trim      bool   `json:"trim,omitempty"`
}

// ClaimMap reads an Identity from raw claims. An empty field uses the adapter's default.
type ClaimMap struct {
	Subject Field `json:"subject"`
	Email   Field `json:"email"`
	Name    Field `json:"name"`
	Phone   Field `json:"phone"`
	AMR     Field `json:"amr"`
	// FixedAMR is for a partner whose claims carry none. It counts only when the
	// partner vouches for MFA.
	FixedAMR []string `json:"fixed_amr,omitempty"`
}

// Over fills m's empty fields from defaults.
func (m ClaimMap) Over(defaults ClaimMap) ClaimMap {
	pick := func(f, d Field) Field {
		if f.Path == "" {
			d.Lowercase = d.Lowercase || f.Lowercase
			d.Trim = d.Trim || f.Trim
			return d
		}
		return f
	}
	out := ClaimMap{
		Subject: pick(m.Subject, defaults.Subject), Email: pick(m.Email, defaults.Email),
		Name: pick(m.Name, defaults.Name), Phone: pick(m.Phone, defaults.Phone), AMR: pick(m.AMR, defaults.AMR),
		FixedAMR: m.FixedAMR,
	}
	if out.FixedAMR == nil {
		out.FixedAMR = defaults.FixedAMR
	}
	return out
}

// Validate refuses paths that can't be read.
func (m ClaimMap) Validate() error {
	for name, f := range map[string]Field{"subject": m.Subject, "email": m.Email, "name": m.Name, "phone": m.Phone, "amr": m.AMR} {
		if f.Path != "" && (strings.HasPrefix(f.Path, ".") || strings.HasSuffix(f.Path, ".") || strings.Contains(f.Path, "..")) {
			return Invalid("claim_map."+name, "not a dotted path")
		}
	}
	return nil
}

// Identity reads the identity from raw claims. A missing subject is refused.
func (m ClaimMap) Identity(claims map[string]any) (Identity, error) {
	id := Identity{
		Subject: m.Subject.read(claims),
		Email:   m.Email.read(claims),
		Name:    m.Name.read(claims),
		Phone:   m.Phone.read(claims),
		Claims:  claims,
	}
	if id.Subject == "" {
		return Identity{}, Refuse(ReasonNoSubject)
	}
	if m.AMR.Path != "" {
		switch v := Lookup(claims, m.AMR.Path).(type) {
		case []any:
			for _, x := range v {
				if s, ok := x.(string); ok {
					id.AMR = append(id.AMR, s)
				}
			}
		case []string:
			id.AMR = slices.Clone(v)
		case string:
			id.AMR = strings.Fields(strings.ReplaceAll(v, ",", " "))
		}
	}
	if len(id.AMR) == 0 {
		id.AMR = slices.Clone(m.FixedAMR)
	}
	return id, nil
}

func (f Field) read(claims map[string]any) string {
	if f.Path == "" {
		return ""
	}
	s := Stringify(Lookup(claims, f.Path))
	if f.Trim {
		s = strings.TrimSpace(s)
	}
	if f.Lowercase {
		s = strings.ToLower(s)
	}
	return s
}

// Lookup follows a dotted path into nested maps.
func Lookup(claims map[string]any, path string) any {
	var cur any = claims
	for part := range strings.SplitSeq(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

// Stringify turns a claim into text: numbers without exponents, so a numeric
// user ID reads as the partner wrote it.
func Stringify(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case []any, map[string]any:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

// Passes reports whether id meets a create partner's allow rules.
func (a Allow) Passes(id Identity) bool {
	if len(a.EmailDomains) > 0 {
		_, domain, ok := strings.Cut(strings.ToLower(id.Email), "@")
		if !ok || !slices.ContainsFunc(a.EmailDomains, func(d string) bool { return strings.EqualFold(strings.TrimPrefix(d, "@"), domain) }) {
			return false
		}
	}
	for path, want := range a.Claims {
		if Stringify(Lookup(id.Claims, path)) != want {
			return false
		}
	}
	return true
}

// VouchedMFA reports whether an identity's amr shows a second factor.
func VouchedMFA(amr []string) bool {
	return slices.ContainsFunc(amr, func(m string) bool { return m == "mfa" || m == "otp" || m == "hwk" })
}

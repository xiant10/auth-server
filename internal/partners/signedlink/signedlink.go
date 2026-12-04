// Package signedlink is the signed_link adapter: a partner redirects a browser,
// or its backend posts, with parameters it signed, such as
// uid=k-1001&ts=1733300000&nonce=n1&sign=…. It calls no one.
package signedlink

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"auth-server/internal/partners"
)

// Kind is this adapter's name.
const Kind = "signed_link"

// Algorithms.
const (
	HMACSHA256  = "hmac-sha256"
	RSASHA256   = "rsa-sha256"
	ECDSASHA256 = "ecdsa-sha256"
)

const (
	defaultMaxAge = 5 * time.Minute
	maxMaxAge     = 15 * time.Minute
	skew          = 30 * time.Second
)

// Adapter checks signed links.
type Adapter struct {
	now func() time.Time
}

// New builds the adapter.
func New(env partners.Env) *Adapter {
	now := env.Now
	if now == nil {
		now = time.Now
	}
	return &Adapter{now: now}
}

func (*Adapter) Kind() string { return Kind }

func (*Adapter) Labels() map[string]string {
	return map[string]string{"en": "Signed link", "zh": "签名链接"}
}

func (*Adapter) BrowserProof() partners.ProofPlace { return partners.ProofGetOrPost }

func (*Adapter) Settings() []partners.Setting {
	return []partners.Setting{
		{Name: "algorithm", Type: "enum", Required: true, Options: []string{HMACSHA256, RSASHA256, ECDSASHA256}, Default: HMACSHA256,
			Labels: map[string]string{"en": "Signature algorithm", "zh": "签名算法"}},
		{Name: "secret", Type: "string", Secret: true,
			Labels: map[string]string{"en": "Shared signing key (HMAC)", "zh": "签名密钥（HMAC）"}},
		{Name: "public_key", Type: "text",
			Labels: map[string]string{"en": "Partner's public key, PEM (RSA or ECDSA)", "zh": "对方公钥 PEM（RSA 或 ECDSA）"}},
		{Name: "subject_param", Type: "string", Default: "uid",
			Labels: map[string]string{"en": "Parameter holding the user ID", "zh": "用户 ID 参数名"}},
		{Name: "timestamp_param", Type: "string", Default: "ts",
			Labels: map[string]string{"en": "Timestamp parameter (Unix seconds or milliseconds)", "zh": "时间戳参数名（秒或毫秒）"}},
		{Name: "nonce_param", Type: "string", Default: "nonce",
			Labels: map[string]string{"en": "Nonce parameter", "zh": "随机数参数名"}},
		{Name: "signature_param", Type: "string", Default: "sign",
			Labels: map[string]string{"en": "Signature parameter", "zh": "签名参数名"}},
		{Name: "signed_params", Type: "list",
			Labels: map[string]string{"en": "Signed parameters, comma separated (empty: all but the signature)", "zh": "参与签名的参数，逗号分隔（留空为除签名外全部）"}},
		{Name: "encoding", Type: "enum", Options: []string{"hex", "base64"}, Default: "hex",
			Labels: map[string]string{"en": "Signature encoding", "zh": "签名编码"}},
		{Name: "max_age", Type: "number", Default: "300",
			Labels: map[string]string{"en": "Maximum age in seconds (at most 900)", "zh": "有效期（秒，最长 900）"}},
	}
}

// DefaultClaims read the subject this adapter puts under "subject", whatever
// the partner's parameter is called, and other fields by their usual names.
func (*Adapter) DefaultClaims() partners.ClaimMap {
	return partners.ClaimMap{
		Subject: partners.Field{Path: "subject"},
		Email:   partners.Field{Path: "email", Lowercase: true, Trim: true},
		Name:    partners.Field{Path: "name", Trim: true},
		Phone:   partners.Field{Path: "phone", Trim: true},
		AMR:     partners.Field{Path: "amr"},
	}
}

// config is a partner's settings, read with their defaults.
type config struct {
	algorithm, subject, timestamp, nonce, signature, encoding string
	signed                                                    []string
	maxAge                                                    time.Duration
	publicKey                                                 crypto.PublicKey
}

func read(settings map[string]string) (config, error) {
	get := func(name, fallback string) string {
		if v := strings.TrimSpace(settings[name]); v != "" {
			return v
		}
		return fallback
	}
	c := config{
		algorithm: get("algorithm", HMACSHA256), subject: get("subject_param", "uid"), timestamp: get("timestamp_param", "ts"),
		nonce: get("nonce_param", "nonce"), signature: get("signature_param", "sign"), encoding: get("encoding", "hex"),
		maxAge: defaultMaxAge,
	}
	switch c.algorithm {
	case HMACSHA256, RSASHA256, ECDSASHA256:
	default:
		return config{}, partners.Invalid("settings.algorithm", "hmac-sha256, rsa-sha256 or ecdsa-sha256; md5 and sha1 are refused")
	}
	if c.encoding != "hex" && c.encoding != "base64" {
		return config{}, partners.Invalid("settings.encoding", "hex or base64")
	}
	if raw := settings["max_age"]; raw != "" {
		secs, err := strconv.Atoi(raw)
		if err != nil || secs <= 0 || time.Duration(secs)*time.Second > maxMaxAge {
			return config{}, partners.Invalid("settings.max_age", "1 to 900 seconds")
		}
		c.maxAge = time.Duration(secs) * time.Second
	}
	for p := range strings.SplitSeq(settings["signed_params"], ",") {
		if p = strings.TrimSpace(p); p != "" {
			c.signed = append(c.signed, p)
		}
	}
	names := []string{c.subject, c.timestamp, c.nonce, c.signature}
	if slices.Contains(names, "") || len(slices.Compact(slices.Sorted(slices.Values(names)))) != 4 {
		return config{}, partners.Invalid("settings.subject_param", "the four parameter names must differ")
	}
	if len(c.signed) > 0 {
		for _, must := range names[:3] {
			if !slices.Contains(c.signed, must) {
				return config{}, partners.Invalid("settings.signed_params", "must include "+must)
			}
		}
		if slices.Contains(c.signed, c.signature) {
			return config{}, partners.Invalid("settings.signed_params", "can't include the signature")
		}
	}
	if c.algorithm != HMACSHA256 {
		key, err := parsePublicKey(settings["public_key"], c.algorithm)
		if err != nil {
			return config{}, err
		}
		c.publicKey = key
	}
	return c, nil
}

func parsePublicKey(text, algorithm string) (crypto.PublicKey, error) {
	if strings.Contains(text, "PRIVATE KEY") {
		return nil, partners.Invalid("settings.public_key", "that's a private key; give only the public one")
	}
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, partners.Invalid("settings.public_key", "required: a PEM public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, partners.Invalid("settings.public_key", "not a PEM public key")
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if algorithm != RSASHA256 || k.N.BitLen() < 2048 {
			return nil, partners.Invalid("settings.public_key", "an RSA key of 2048 bits or more, with rsa-sha256")
		}
	case *ecdsa.PublicKey:
		if algorithm != ECDSASHA256 {
			return nil, partners.Invalid("settings.public_key", "an ECDSA key goes with ecdsa-sha256")
		}
	default:
		return nil, partners.Invalid("settings.public_key", "an RSA or ECDSA key")
	}
	return key, nil
}

// Validate checks settings. An HMAC partner's secret is checked for length when set.
func (*Adapter) Validate(_ context.Context, settings, secrets map[string]string) error {
	c, err := read(settings)
	if err != nil {
		return err
	}
	if secret, ok := secrets["secret"]; ok && c.algorithm == HMACSHA256 && len(secret) < 16 {
		return partners.Invalid("secrets.secret", "at least 16 characters")
	}
	return nil
}

// Check reads the settings back, since there's nothing to call.
func (*Adapter) Check(_ context.Context, p partners.Partner) (map[string]any, error) {
	c, err := read(p.Settings)
	if err != nil {
		return nil, err
	}
	if c.algorithm == HMACSHA256 && p.Secret("secret") == "" {
		return nil, partners.Invalid("secrets.secret", "required for hmac-sha256")
	}
	signed := "all but " + c.signature
	if len(c.signed) > 0 {
		signed = strings.Join(c.signed, ",")
	}
	return map[string]any{"algorithm": c.algorithm, "signed_params": signed, "max_age": int(c.maxAge.Seconds())}, nil
}

// Canonical is the string a partner signs: the signed parameters sorted by
// name, as key=value joined by &, values as sent (not escaped).
func Canonical(values url.Values, signed []string, signature string) string {
	names := signed
	if len(names) == 0 {
		for name := range values {
			if name != signature {
				names = append(names, name)
			}
		}
	}
	names = slices.Sorted(slices.Values(names))
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+values.Get(name))
	}
	return strings.Join(parts, "&")
}

// Verify checks a signed link.
func (a *Adapter) Verify(_ context.Context, p partners.Partner, in partners.Proof) (partners.Verified, error) {
	c, err := read(p.Settings)
	if err != nil {
		return partners.Verified{}, partners.Unavailable("partner misconfigured: " + err.Error())
	}
	values := in.Values
	if in.Backend {
		if values, err = url.ParseQuery(in.Raw); err != nil {
			return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
		}
	}
	// A repeated parameter could be read one way and signed another.
	for _, all := range values {
		if len(all) != 1 {
			return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
		}
	}
	// Values are signed raw, so one holding & could be re-split into other
	// parameters with the same canonical string; a name holding = likewise.
	for _, name := range signedNames(values, c) {
		if strings.ContainsAny(name, "&=") || strings.Contains(values.Get(name), "&") {
			return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
		}
	}
	sig, err := decode(values.Get(c.signature), c.encoding)
	if err != nil || len(sig) == 0 {
		return partners.Verified{}, partners.Refuse(partners.ReasonBadSignature)
	}
	message := []byte(Canonical(values, c.signed, c.signature))
	digest := sha256.Sum256(message)
	switch c.algorithm {
	case HMACSHA256:
		secret := p.Secret("secret")
		if secret == "" {
			return partners.Verified{}, partners.Unavailable("partner has no secret")
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(message)
		if !hmac.Equal(mac.Sum(nil), sig) {
			return partners.Verified{}, partners.Refuse(partners.ReasonBadSignature)
		}
	case RSASHA256:
		if rsa.VerifyPKCS1v15(c.publicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], sig) != nil {
			return partners.Verified{}, partners.Refuse(partners.ReasonBadSignature)
		}
	case ECDSASHA256:
		if !ecdsa.VerifyASN1(c.publicKey.(*ecdsa.PublicKey), digest[:], sig) {
			return partners.Verified{}, partners.Refuse(partners.ReasonBadSignature)
		}
	}
	at, err := timestamp(values.Get(c.timestamp))
	if err != nil {
		return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
	}
	now := a.now()
	if at.After(now.Add(skew)) || now.After(at.Add(c.maxAge+skew)) {
		return partners.Verified{}, partners.Refuse(partners.ReasonExpired)
	}
	nonce := values.Get(c.nonce)
	if nonce == "" || len(nonce) > 128 {
		return partners.Verified{}, partners.Refuse(partners.ReasonMalformed)
	}
	// Only what was signed is read: an unsigned email or amr appended to a
	// valid link must not count.
	claims := map[string]any{}
	for _, name := range signedNames(values, c) {
		if values.Has(name) {
			claims[name] = values.Get(name)
		}
	}
	claims["subject"] = values.Get(c.subject)
	return partners.Verified{Claims: claims, ReplayKey: "nonce:" + nonce, ExpiresAt: at.Add(c.maxAge + skew)}, nil
}

// signedNames are the parameters a link's signature covers.
func signedNames(values url.Values, c config) []string {
	if len(c.signed) > 0 {
		return c.signed
	}
	names := make([]string, 0, len(values))
	for name := range values {
		if name != c.signature {
			names = append(names, name)
		}
	}
	return names
}

func timestamp(raw string) (time.Time, error) {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, errors.New("bad timestamp")
	}
	if n > 1e12 {
		return time.UnixMilli(n), nil
	}
	return time.Unix(n, 0), nil
}

func decode(s, encoding string) ([]byte, error) {
	if encoding == "hex" {
		return hex.DecodeString(strings.ToLower(s))
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("bad base64")
}

// Sign signs values as a partner configured with settings would, with an HMAC
// secret or a private key. It's for tests, the dev helper and partners' examples.
func Sign(values url.Values, settings map[string]string, secret string, key crypto.Signer) (string, error) {
	c, err := read(settings)
	if err != nil {
		return "", err
	}
	message := []byte(Canonical(values, c.signed, c.signature))
	var sig []byte
	switch c.algorithm {
	case HMACSHA256:
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(message)
		sig = mac.Sum(nil)
	default:
		digest := sha256.Sum256(message)
		if sig, err = key.Sign(rand.Reader, digest[:], crypto.SHA256); err != nil {
			return "", err
		}
	}
	if c.encoding == "base64" {
		return base64.StdEncoding.EncodeToString(sig), nil
	}
	return hex.EncodeToString(sig), nil
}

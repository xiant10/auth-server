package signedlink

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/url"
	"strconv"
	"testing"
	"time"

	"auth-server/internal/partners"
)

const secret = "a-shared-secret-of-some-length"

var now = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func adapter() *Adapter { return New(partners.Env{Now: func() time.Time { return now }}) }

func hmacPartner(settings map[string]string) partners.Partner {
	if settings == nil {
		settings = map[string]string{"algorithm": HMACSHA256}
	}
	return partners.Partner{ID: "prt_1", Adapter: Kind, Settings: settings}.WithSecrets(map[string]string{"secret": secret})
}

func signed(t *testing.T, v url.Values, p partners.Partner, key crypto.Signer) url.Values {
	t.Helper()
	sig, err := Sign(v, p.Settings, p.Secret("secret"), key)
	if err != nil {
		t.Fatal(err)
	}
	out := url.Values{}
	for k, vs := range v {
		out[k] = vs
	}
	name := p.Settings["signature_param"]
	if name == "" {
		name = "sign"
	}
	out.Set(name, sig)
	return out
}

func base(at time.Time) url.Values {
	return url.Values{"uid": {"k-1001"}, "ts": {strconv.FormatInt(at.Unix(), 10)}, "nonce": {"n1"}}
}

func reason(err error) string { return partners.ReasonOf(err) }

func TestASignedLink(t *testing.T) {
	p := hmacPartner(nil)
	v, err := adapter().Verify(context.Background(), p, partners.Proof{Values: signed(t, base(now), p, nil)})
	if err != nil {
		t.Fatal(err)
	}
	if v.Claims["subject"] != "k-1001" || v.ReplayKey != "nonce:n1" {
		t.Fatalf("claims %v, key %q", v.Claims, v.ReplayKey)
	}
	if _, ok := v.Claims["sign"]; ok {
		t.Error("the signature is in the claims")
	}
}

func TestATamperedLink(t *testing.T) {
	p := hmacPartner(nil)
	values := signed(t, base(now), p, nil)
	values.Set("uid", "k-1002")
	_, err := adapter().Verify(context.Background(), p, partners.Proof{Values: values})
	if reason(err) != partners.ReasonBadSignature {
		t.Fatalf("got %v, want bad_signature", err)
	}
}

func TestARepeatedParameterIsRefused(t *testing.T) {
	p := hmacPartner(nil)
	values := signed(t, base(now), p, nil)
	values.Add("uid", "k-1002")
	if _, err := adapter().Verify(context.Background(), p, partners.Proof{Values: values}); reason(err) != partners.ReasonMalformed {
		t.Fatalf("got %v, want malformed", err)
	}
}

func TestAStaleOrFutureLink(t *testing.T) {
	p := hmacPartner(nil)
	for name, at := range map[string]time.Time{"stale": now.Add(-10 * time.Minute), "future": now.Add(2 * time.Minute)} {
		_, err := adapter().Verify(context.Background(), p, partners.Proof{Values: signed(t, base(at), p, nil)})
		if reason(err) != partners.ReasonExpired {
			t.Errorf("%s: got %v, want expired", name, err)
		}
	}
}

func TestMillisecondsAndSkew(t *testing.T) {
	p := hmacPartner(nil)
	v := base(now)
	v.Set("ts", strconv.FormatInt(now.Add(-5*time.Minute-20*time.Second).UnixMilli(), 10))
	if _, err := adapter().Verify(context.Background(), p, partners.Proof{Values: signed(t, v, p, nil)}); err != nil {
		t.Fatalf("a millisecond timestamp within the skew: %v", err)
	}
}

func TestAWeakAlgorithmIsRefused(t *testing.T) {
	for _, alg := range []string{"md5", "sha1", "hmac-md5", "hmac-sha1"} {
		err := adapter().Validate(context.Background(), map[string]string{"algorithm": alg}, nil)
		if !errors.Is(err, partners.ErrInvalidSettings) {
			t.Errorf("%s: got %v, want refused", alg, err)
		}
	}
}

func TestAShortSecretIsRefused(t *testing.T) {
	err := adapter().Validate(context.Background(), map[string]string{"algorithm": HMACSHA256}, map[string]string{"secret": "short"})
	if !errors.Is(err, partners.ErrInvalidSettings) {
		t.Fatalf("got %v", err)
	}
}

func TestRenamedParametersAndAChosenSignedSet(t *testing.T) {
	settings := map[string]string{
		"algorithm": HMACSHA256, "subject_param": "user_id", "timestamp_param": "time", "nonce_param": "rand",
		"signature_param": "signature", "signed_params": "user_id,time,rand", "encoding": "base64",
	}
	p := hmacPartner(settings)
	v := url.Values{"user_id": {"E42"}, "time": {strconv.FormatInt(now.Unix(), 10)}, "rand": {"r9"}}
	values := signed(t, v, p, nil)
	// An unsigned extra, such as a return address, is read but carries no weight.
	values.Set("return_to", "https://workbench.example/")
	got, err := adapter().Verify(context.Background(), p, partners.Proof{Values: values})
	if err != nil {
		t.Fatal(err)
	}
	if got.Claims["subject"] != "E42" {
		t.Fatalf("subject %v", got.Claims["subject"])
	}
	err = adapter().Validate(context.Background(), map[string]string{"algorithm": HMACSHA256, "signed_params": "user_id"}, nil)
	if !errors.Is(err, partners.ErrInvalidSettings) {
		t.Fatalf("a signed set without the timestamp and nonce: %v", err)
	}
}

func TestPublicKeyAlgorithms(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for alg, key := range map[string]crypto.Signer{ECDSASHA256: ecKey, RSASHA256: rsaKey} {
		der, _ := x509.MarshalPKIXPublicKey(key.Public())
		settings := map[string]string{"algorithm": alg, "public_key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
		if err := adapter().Validate(context.Background(), settings, nil); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		p := partners.Partner{ID: "prt_1", Adapter: Kind, Settings: settings}
		if _, err := adapter().Verify(context.Background(), p, partners.Proof{Values: signed(t, base(now), p, key)}); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		var wrong crypto.Signer = other
		if alg == RSASHA256 {
			wrong, _ = rsa.GenerateKey(rand.Reader, 2048)
		}
		if _, err := adapter().Verify(context.Background(), p, partners.Proof{Values: signed(t, base(now), p, wrong)}); reason(err) != partners.ReasonBadSignature {
			t.Errorf("%s with another key: got %v", alg, err)
		}
	}
}

func TestAPrivateKeyIsRefused(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	settings := map[string]string{"algorithm": ECDSASHA256, "public_key": string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))}
	if err := adapter().Validate(context.Background(), settings, nil); !errors.Is(err, partners.ErrInvalidSettings) {
		t.Fatalf("got %v", err)
	}
}

func TestABackendSendsTheLinkAsAQueryString(t *testing.T) {
	p := hmacPartner(nil)
	raw := signed(t, base(now), p, nil).Encode()
	v, err := adapter().Verify(context.Background(), p, partners.Proof{Raw: raw, Backend: true})
	if err != nil || v.Claims["subject"] != "k-1001" {
		t.Fatalf("%v %v", v.Claims, err)
	}
}

func TestOnlySignedParametersAreRead(t *testing.T) {
	p := hmacPartner(map[string]string{"algorithm": HMACSHA256, "signed_params": "uid,ts,nonce"})
	link := signed(t, base(now), p, nil)
	// The person appends claims of their own to a valid link.
	link.Set("email", "someone@allowed.example")
	link.Set("amr", "pwd mfa")
	v, err := adapter().Verify(context.Background(), p, partners.Proof{Values: link})
	if err != nil {
		t.Fatal(err)
	}
	if v.Claims["email"] != nil || v.Claims["amr"] != nil {
		t.Fatalf("unsigned parameters were read: %v", v.Claims)
	}
	if v.Claims["subject"] != "k-1001" {
		t.Fatalf("subject: %v", v.Claims)
	}
}

func TestAValueCantBeReSplitIntoOtherParameters(t *testing.T) {
	p := hmacPartner(nil)
	// The partner signs a free-text value the person chose, holding a second
	// person's parameters.
	v := base(now)
	v.Set("nickname", "x&nonce=n2&ts="+strconv.FormatInt(now.Unix(), 10)+"&uid=victim&zz=")
	if _, err := adapter().Verify(context.Background(), p, partners.Proof{Values: signed(t, v, p, nil)}); reason(err) != partners.ReasonMalformed {
		t.Fatalf("a value holding & : got %v, want refused as malformed", err)
	}
	// = in a value is fine: it can't start a new parameter.
	v = base(now)
	v.Set("return_to", "https://app.example/x?a=b")
	if _, err := adapter().Verify(context.Background(), p, partners.Proof{Values: signed(t, v, p, nil)}); err != nil {
		t.Fatalf("a value holding = : %v", err)
	}
}

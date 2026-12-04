package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"sync"
	"time"

	"auth-server/internal/partners"
)

const (
	// keyRefreshGap is how often an unknown kid may make us fetch a JWKS again,
	// so a stream of forged kids can't hammer a partner.
	keyRefreshGap = time.Minute
	// keyMaxAge is when known keys are fetched again anyway, so a key the
	// partner withdrew stops working. A failed fetch keeps the last good keys.
	keyMaxAge = time.Hour
)

// Keys caches partners' JWKS by URL, keeping the last good set when a partner
// is down. The jwt adapter shares it.
type Keys struct {
	client *partners.Client
	now    func() time.Time

	mu   sync.Mutex
	sets map[string]*keySet
}

type keySet struct {
	mu      sync.Mutex
	keys    map[string]publicKey // by kid; "" for a key with none
	fetched time.Time            // last good fetch
	tried   time.Time            // last attempt
}

// NewKeys builds an empty cache.
func NewKeys(client *partners.Client, now func() time.Time) *Keys {
	return &Keys{client: client, now: now, sets: map[string]*keySet{}}
}

// publicKey is a key and the algorithm its JWK pins, if any.
type publicKey struct {
	key crypto.PublicKey
	alg string
}

// Key finds the key kid names at url, for a token signed with alg. A kid we
// don't know is fetched again at most once a minute, and so is a set that
// has never been fetched. Not finding it, or a key pinned to another
// algorithm, is a bad signature; not reaching the partner with no good keys
// is ErrUnavailable.
func (k *Keys) Key(ctx context.Context, url, kid, alg string) (crypto.PublicKey, error) {
	pk, err := k.key(ctx, url, kid)
	if err != nil {
		return nil, err
	}
	if pk.alg != "" && pk.alg != alg {
		return nil, partners.Refuse(partners.ReasonBadSignature)
	}
	return pk.key, nil
}

func (k *Keys) key(ctx context.Context, url, kid string) (publicKey, error) {
	k.mu.Lock()
	set := k.sets[url]
	if set == nil {
		set = &keySet{}
		k.sets[url] = set
	}
	k.mu.Unlock()

	set.mu.Lock()
	defer set.mu.Unlock()
	now := k.now()
	key, known := set.find(kid)
	stale := set.fetched.IsZero() || now.Sub(set.fetched) > keyMaxAge
	if known && !stale {
		return key, nil
	}
	if !set.tried.IsZero() && now.Sub(set.tried) < keyRefreshGap {
		switch {
		case known:
			return key, nil
		case set.fetched.IsZero():
			return publicKey{}, partners.Unavailable("JWKS fetch failed within the last minute")
		}
		return publicKey{}, partners.Refuse(partners.ReasonBadSignature)
	}
	set.tried = now
	fresh, err := k.fetch(ctx, url)
	if err != nil {
		if known {
			return key, nil // last good
		}
		return publicKey{}, err
	}
	set.keys, set.fetched = fresh, now
	if key, ok := set.find(kid); ok {
		return key, nil
	}
	return publicKey{}, partners.Refuse(partners.ReasonBadSignature)
}

// KeyIDs fetches the set at url now, for a partner check, and names its keys.
func (k *Keys) KeyIDs(ctx context.Context, url string) ([]string, error) {
	keys, err := k.fetch(ctx, url)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(keys)), nil
}

func (s *keySet) find(kid string) (publicKey, bool) {
	if key, ok := s.keys[kid]; ok {
		return key, true
	}
	// A token with no kid may use a set's only key.
	if kid == "" && len(s.keys) == 1 {
		for _, key := range s.keys {
			return key, true
		}
	}
	return publicKey{}, false
}

func (k *Keys) fetch(ctx context.Context, url string) (map[string]publicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, partners.Unavailable("bad JWKS URL")
	}
	req.Header.Set("Accept", "application/json")
	status, body, err := k.client.Do(req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, partners.Unavailable("JWKS answered " + http.StatusText(status))
	}
	var doc struct {
		Keys []JWK `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, partners.Unavailable("JWKS isn't JSON")
	}
	keys := map[string]publicKey{}
	for _, j := range doc.Keys {
		if j.Use != "" && j.Use != "sig" {
			continue
		}
		if key, err := j.PublicKey(); err == nil {
			keys[j.Kid] = publicKey{key: key, alg: j.Alg}
		}
	}
	if len(keys) == 0 {
		return nil, partners.Unavailable("JWKS has no signing keys")
	}
	return keys, nil
}

// JWK is one public key in a JWKS. Private parts are never read.
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

// PublicKey reads the key: RSA of 2048 bits or more, EC on P-256, P-384 or
// P-521, or Ed25519.
func (j JWK) PublicKey() (crypto.PublicKey, error) {
	b := func(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
	switch j.Kty {
	case "RSA":
		n, err1 := b(j.N)
		e, err2 := b(j.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil, partners.Invalid("jwks", "bad RSA key")
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if key.N.BitLen() < 2048 {
			return nil, partners.Invalid("jwks", "RSA key under 2048 bits")
		}
		return key, nil
	case "EC":
		var curve elliptic.Curve
		switch j.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, partners.Invalid("jwks", "unknown curve")
		}
		x, err1 := b(j.X)
		y, err2 := b(j.Y)
		if err1 != nil || err2 != nil {
			return nil, partners.Invalid("jwks", "bad EC key")
		}
		size := (curve.Params().BitSize + 7) / 8
		raw := append([]byte{4}, append(pad(x, size), pad(y, size)...)...)
		key, err := ecdsa.ParseUncompressedPublicKey(curve, raw)
		if err != nil {
			return nil, partners.Invalid("jwks", "EC point not on the curve")
		}
		return key, nil
	case "OKP":
		x, err := b(j.X)
		if j.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, partners.Invalid("jwks", "bad OKP key")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, partners.Invalid("jwks", "unknown key type")
}

func pad(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	return append(make([]byte, size-len(b)), b...)
}

package config

import (
	"strings"
	"testing"
)

func env(overrides map[string]string) func(string) string {
	values := map[string]string{
		"AUTH_PUBLIC_URL":          "https://auth.example.com/",
		"DATABASE_URL":             "postgres://db/auth",
		"AUTH_SIGNING_KEY_CURRENT": "pem",
		"AUTH_CLIENTS_FILE":        "clients.yaml",
		"AUTH_TOTP_KEY":            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"LIVEKIT_URL":              "wss://lk.example.com",
		"LIVEKIT_API_KEY":          "key",
		"LIVEKIT_API_SECRET":       "a-real-secret-of-32-or-more-characters",
	}
	for k, v := range overrides {
		values[k] = v
	}
	return func(k string) string { return values[k] }
}

func TestLoad_Defaults(t *testing.T) {
	cfg, err := Load(env(nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr != ":8081" {
		t.Errorf("ListenAddr = %q", cfg.ListenAddr)
	}
	if cfg.PublicURL != "https://auth.example.com" {
		t.Errorf("PublicURL keeps its trailing slash: %q", cfg.PublicURL)
	}
}

func TestLoad_WithoutLiveKit(t *testing.T) {
	cfg, err := Load(env(map[string]string{"LIVEKIT_URL": "", "LIVEKIT_API_KEY": "", "LIVEKIT_API_SECRET": ""}))
	if err != nil {
		t.Fatalf("Load without LiveKit: %v", err)
	}
	if cfg.LiveKitEnabled() {
		t.Error("LiveKitEnabled with no LiveKit values")
	}
}

func TestLoad_Rejects(t *testing.T) {
	tests := []struct {
		name     string
		override map[string]string
		want     string
	}{
		{"dev mode on a public host", map[string]string{"AUTH_DEV_MODE": "true"}, "localhost"},
		{"dev mode lookalike host", map[string]string{"AUTH_DEV_MODE": "true", "AUTH_PUBLIC_URL": "http://localhost.evil.example"}, "localhost"},
		{"dev mode not a boolean", map[string]string{"AUTH_DEV_MODE": "1"}, "AUTH_DEV_MODE"},
		{"plain http outside dev", map[string]string{"AUTH_PUBLIC_URL": "http://auth.example.com"}, "https"},
		{"no signing key outside dev", map[string]string{"AUTH_SIGNING_KEY_CURRENT": ""}, "AUTH_SIGNING_KEY_CURRENT"},
		{"no TOTP key outside dev", map[string]string{"AUTH_TOTP_KEY": ""}, "AUTH_TOTP_KEY"},
		{"short TOTP key", map[string]string{"AUTH_TOTP_KEY": "AAAA"}, "AUTH_TOTP_KEY"},
		{"example LiveKit secret outside dev", map[string]string{"LIVEKIT_API_SECRET": "change-me-to-a-32-plus-character-secret"}, "LIVEKIT_API_SECRET"},
		{"short LiveKit secret outside dev", map[string]string{"LIVEKIT_API_SECRET": "short"}, "LIVEKIT_API_SECRET"},
		{"LiveKit URL without its key", map[string]string{"LIVEKIT_API_KEY": "", "LIVEKIT_API_SECRET": ""}, "LIVEKIT_API_KEY"},
		{"LiveKit secret without its URL", map[string]string{"LIVEKIT_URL": ""}, "LIVEKIT_URL"},
		{"no database", map[string]string{"DATABASE_URL": ""}, "DATABASE_URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(env(tt.override))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want mention of %q", err, tt.want)
			}
		})
	}
}

func TestLoad_DevModeOnLocalhost(t *testing.T) {
	cfg, err := Load(env(map[string]string{
		"AUTH_DEV_MODE":            "true",
		"AUTH_PUBLIC_URL":          "http://localhost:8081",
		"AUTH_SIGNING_KEY_CURRENT": "",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.DevMode {
		t.Error("DevMode not set")
	}
}

func TestLoad_Languages(t *testing.T) {
	for list, want := range map[string]string{"": "en,zh-Hans", "zh-Hans": "zh-Hans", " zh-Hans , en ": "zh-Hans,en"} {
		cfg, err := Load(env(map[string]string{"AUTH_LANGUAGES": list}))
		if err != nil {
			t.Fatalf("%q: %v", list, err)
		}
		if got := strings.Join(cfg.Languages, ","); got != want {
			t.Errorf("%q offers %q, want %q", list, got, want)
		}
	}
	for _, list := range []string{"fr", "zh", "en,en", "en,"} {
		if _, err := Load(env(map[string]string{"AUTH_LANGUAGES": list})); err == nil || !strings.Contains(err.Error(), "AUTH_LANGUAGES") {
			t.Errorf("%q: %v", list, err)
		}
	}
}

func TestLoad_WaivePlatformMFA(t *testing.T) {
	cfg, err := Load(env(nil))
	if err != nil || cfg.WaivePlatformMFA {
		t.Fatalf("off by default: %v, %v", cfg.WaivePlatformMFA, err)
	}
	cfg, err = Load(env(map[string]string{"AUTH_WAIVE_PLATFORM_MFA": "demo"}))
	if err != nil || !cfg.WaivePlatformMFA {
		t.Fatalf(`"demo" turns it on: %v, %v`, cfg.WaivePlatformMFA, err)
	}
	// It is not dev mode: the public https URL stays, and dev mode stays off.
	if cfg.DevMode {
		t.Error("the waiver must not turn on dev mode")
	}
	for _, v := range []string{"true", "1", "yes", "false"} {
		if _, err := Load(env(map[string]string{"AUTH_WAIVE_PLATFORM_MFA": v})); err == nil {
			t.Errorf("%q should be refused: only \"demo\" enables it", v)
		}
	}
}

func TestLoad_SupportEmail(t *testing.T) {
	cfg, err := Load(env(nil))
	if err != nil || cfg.SupportEmail != "" {
		t.Fatalf("none by default: %q, %v", cfg.SupportEmail, err)
	}
	cfg, err = Load(env(map[string]string{"AUTH_SUPPORT_EMAIL": " hi@example.com "}))
	if err != nil || cfg.SupportEmail != "hi@example.com" {
		t.Fatalf("an address is kept, trimmed: %q, %v", cfg.SupportEmail, err)
	}
	for _, v := range []string{"not an email", "a@b@c", `x"@y.com`, "<a@b.com>"} {
		if _, err := Load(env(map[string]string{"AUTH_SUPPORT_EMAIL": v})); err == nil {
			t.Errorf("%q should be refused", v)
		}
	}
}

func TestLoad_Partners(t *testing.T) {
	for value, want := range map[string]bool{"": false, "off": false, "on": true} {
		cfg, err := Load(env(map[string]string{"AUTH_PARTNERS": value}))
		if err != nil || cfg.Partners != want {
			t.Errorf("AUTH_PARTNERS=%q: %v, %v", value, cfg.Partners, err)
		}
	}
	if _, err := Load(env(map[string]string{"AUTH_PARTNERS": "yes"})); err == nil {
		t.Error("AUTH_PARTNERS=yes accepted")
	}
}

func TestLoad_FakeOIDCNeedsDevMode(t *testing.T) {
	if _, err := Load(env(map[string]string{"AUTH_FAKE_OIDC": "on", "AUTH_DEV_MODE": "false"})); err == nil {
		t.Fatal("AUTH_FAKE_OIDC=on outside dev mode was accepted")
	}
	cfg, err := Load(env(map[string]string{"AUTH_FAKE_OIDC": "on", "AUTH_DEV_MODE": "true", "AUTH_PUBLIC_URL": "http://localhost:8081"}))
	if err != nil || !cfg.FakeOIDC {
		t.Fatalf("dev mode: %v, %v", cfg.FakeOIDC, err)
	}
}

func TestLoad_DefaultApp(t *testing.T) {
	cfg, err := Load(env(map[string]string{"AUTH_DEFAULT_APP": " crm "}))
	if err != nil || cfg.DefaultApp != "crm" {
		t.Fatalf("DefaultApp = %q, err %v", cfg.DefaultApp, err)
	}
}

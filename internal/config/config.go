// Package config loads the service configuration from environment variables.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"auth-server/internal/identity"
)

// Config is the validated service configuration.
type Config struct {
	ListenAddr string
	// OTLPEndpoint is an OTLP/HTTP URL, such as http://collector:4318. Empty turns telemetry off.
	OTLPEndpoint string
	// ToolGateway is AUTH_TOOL_GATEWAY: where ai-gateway-tools runs, tokens for
	// runtimes with a tool_audience go only to it.
	ToolGateway bool
	// PublicURL is the external base URL and the JWT issuer.
	PublicURL   string
	DatabaseURL string
	// DevMode enables the password grant. It is refused unless PublicURL is
	// localhost.
	DevMode bool
	// WaivePlatformMFA is AUTH_WAIVE_PLATFORM_MFA=demo. It lets a platform or tenant admin act
	// without a second factor, as dev mode does, and changes nothing else. For a demo whose
	// admin has no authenticator: anyone with that password has every tenant and user.
	WaivePlatformMFA bool
	// SupportEmail is AUTH_SUPPORT_EMAIL, an address the sign-in page offers for help. Unset, it shows none.
	SupportEmail string

	// SigningKeyCurrent and SigningKeyNext are PEM-encoded P-256 private keys.
	SigningKeyCurrent string
	SigningKeyNext    string

	// ClientsFile is the reviewed YAML list of OAuth clients.
	ClientsFile string
	// PermissionsDir holds one <module>.yaml per deployed module with business
	// roles, mounted from the overlay's catalog ConfigMap. Empty means none.
	PermissionsDir string
	// TOTPKey is the 32-byte AES key for stored TOTP secrets. Empty in dev mode
	// means a throwaway key.
	TOTPKey []byte
	// DefaultRegion applies to phone numbers with no country code.
	DefaultRegion string
	// TrustProxy reads the client IP from the ingress's X-Forwarded-For.
	TrustProxy bool
	// ConsoleURL is the platform console, t10-console, and
	// WorkbenchURL the client where tenant admins work. /admin and the account
	// page link to them.
	ConsoleURL, WorkbenchURL string
	// AppURLs is AUTH_APP_URLS, module=url comma separated: modules with their own
	// web app, for the landing page. Any other app link goes through workbench.
	AppURLs map[string]string
	// DefaultApp is AUTH_DEFAULT_APP, the module whose app people start in after
	// signing in when neither they nor their tenant chose. Empty is Workbench.
	DefaultApp string
	// Languages is AUTH_LANGUAGES, comma separated, the default first: the only ones
	// people can choose. Unset offers every language t10 has.
	Languages []string

	LiveKitURL       string
	LiveKitAPIKey    string
	LiveKitAPISecret string

	// Partners is AUTH_PARTNERS=on: tenants may trust partners that have already
	// signed people in. Off, its routes answer 404.
	Partners bool
	// FakeOIDC is AUTH_FAKE_OIDC=on: a fake OIDC provider at /dev/fake-oidc,
	// to try partner sign-in with. Dev mode only.
	FakeOIDC bool

	// WeChatAppID and WeChatAppSecret turn on sign-in from the WeChat mini-program.
	// Both, or neither.
	WeChatAppID, WeChatAppSecret string
}

// Load reads and validates the configuration through getenv.
func Load(getenv func(string) string) (Config, error) {
	cfg := Config{
		ListenAddr:        getenv("AUTH_LISTEN_ADDR"),
		OTLPEndpoint:      getenv("OTEL_EXPORTER_OTLP_ENDPOINT"),
		ToolGateway:       getenv("AUTH_TOOL_GATEWAY") == "true",
		PublicURL:         strings.TrimRight(getenv("AUTH_PUBLIC_URL"), "/"),
		DatabaseURL:       getenv("DATABASE_URL"),
		SigningKeyCurrent: getenv("AUTH_SIGNING_KEY_CURRENT"),
		SigningKeyNext:    getenv("AUTH_SIGNING_KEY_NEXT"),
		ClientsFile:       getenv("AUTH_CLIENTS_FILE"),
		PermissionsDir:    getenv("AUTH_PERMISSIONS_DIR"),
		DefaultRegion:     getenv("AUTH_DEFAULT_REGION"),
		TrustProxy:        getenv("AUTH_TRUST_PROXY") == "true",
		ConsoleURL:        strings.TrimRight(getenv("AUTH_CONSOLE_URL"), "/"),
		WorkbenchURL:      strings.TrimRight(getenv("AUTH_WORKBENCH_URL"), "/"),
		AppURLs:           appURLs(getenv("AUTH_APP_URLS")),
		DefaultApp:        strings.TrimSpace(getenv("AUTH_DEFAULT_APP")),
		LiveKitURL:        getenv("LIVEKIT_URL"),
		LiveKitAPIKey:     getenv("LIVEKIT_API_KEY"),
		LiveKitAPISecret:  getenv("LIVEKIT_API_SECRET"),
		WeChatAppID:       getenv("WECHAT_APP_ID"),
		WeChatAppSecret:   getenv("WECHAT_APP_SECRET"),
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8081"
	}
	if cfg.DefaultRegion == "" {
		cfg.DefaultRegion = "CN"
	}
	if encoded := getenv("AUTH_TOTP_KEY"); encoded != "" {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) != 32 {
			return Config{}, errors.New("AUTH_TOTP_KEY must be 32 bytes of base64")
		}
		cfg.TOTPKey = key
	}
	languages, err := identity.ParseLanguages(getenv("AUTH_LANGUAGES"))
	if err != nil {
		return Config{}, fmt.Errorf("AUTH_LANGUAGES: %w", err)
	}
	cfg.Languages = languages
	switch getenv("AUTH_DEV_MODE") {
	case "", "false":
	case "true":
		cfg.DevMode = true
	default:
		return Config{}, errors.New("AUTH_DEV_MODE must be true or false")
	}
	switch getenv("AUTH_PARTNERS") {
	case "", "off":
	case "on":
		cfg.Partners = true
	default:
		return Config{}, errors.New(`AUTH_PARTNERS must be "on", "off" or unset`)
	}
	switch getenv("AUTH_FAKE_OIDC") {
	case "", "off":
	case "on":
		if !cfg.DevMode {
			return Config{}, errors.New("AUTH_FAKE_OIDC needs AUTH_DEV_MODE=true")
		}
		cfg.FakeOIDC = true
	default:
		return Config{}, errors.New(`AUTH_FAKE_OIDC must be "on", "off" or unset`)
	}
	switch getenv("AUTH_WAIVE_PLATFORM_MFA") {
	case "":
	case "demo":
		cfg.WaivePlatformMFA = true
	default:
		return Config{}, errors.New(`AUTH_WAIVE_PLATFORM_MFA must be "demo" or unset`)
	}
	cfg.SupportEmail = strings.TrimSpace(getenv("AUTH_SUPPORT_EMAIL"))
	if cfg.SupportEmail != "" && (strings.ContainsAny(cfg.SupportEmail, " \t\r\n<>\"'") || strings.Count(cfg.SupportEmail, "@") != 1) {
		return Config{}, errors.New("AUTH_SUPPORT_EMAIL must be one email address")
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	required := map[string]string{
		"AUTH_PUBLIC_URL":   c.PublicURL,
		"DATABASE_URL":      c.DatabaseURL,
		"AUTH_CLIENTS_FILE": c.ClientsFile,
	}
	for name, value := range required {
		if value == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	// LiveKit is optional: without it the server runs with voice off. Part of it
	// set is a mistake, not a choice.
	if c.LiveKitURL != "" || c.LiveKitAPIKey != "" || c.LiveKitAPISecret != "" {
		// In order, so the error names the same one every time.
		for _, v := range [...]struct{ name, value string }{
			{"LIVEKIT_URL", c.LiveKitURL}, {"LIVEKIT_API_KEY", c.LiveKitAPIKey}, {"LIVEKIT_API_SECRET", c.LiveKitAPISecret},
		} {
			if v.value == "" {
				return fmt.Errorf("%s is required when LiveKit is configured; set all three LIVEKIT_ values or none", v.name)
			}
		}
	}
	public, err := url.Parse(c.PublicURL)
	if err != nil || public.Host == "" {
		return fmt.Errorf("AUTH_PUBLIC_URL is not a valid URL: %q", c.PublicURL)
	}
	if c.DevMode {
		if !isLocalhost(public.Hostname()) {
			return fmt.Errorf("AUTH_DEV_MODE requires a localhost AUTH_PUBLIC_URL, got %q", c.PublicURL)
		}
		return nil
	}
	if public.Scheme != "https" {
		return errors.New("AUTH_PUBLIC_URL must use https outside dev mode")
	}
	if c.SigningKeyCurrent == "" {
		return errors.New("AUTH_SIGNING_KEY_CURRENT is required outside dev mode")
	}
	if c.TOTPKey == nil {
		return errors.New("AUTH_TOTP_KEY is required outside dev mode")
	}
	if c.LiveKitEnabled() && (len(c.LiveKitAPISecret) < 32 || strings.HasPrefix(c.LiveKitAPISecret, "change-me")) {
		return errors.New("LIVEKIT_API_SECRET must be a real secret of 32 or more characters outside dev mode")
	}
	return nil
}

// LiveKitEnabled reports whether voice is on: all three LiveKit values set.
func (c Config) LiveKitEnabled() bool {
	return c.LiveKitURL != "" && c.LiveKitAPIKey != "" && c.LiveKitAPISecret != ""
}

func isLocalhost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func appURLs(raw string) map[string]string {
	out := map[string]string{}
	for _, entry := range strings.Split(raw, ",") {
		if id, address, ok := strings.Cut(strings.TrimSpace(entry), "="); ok && id != "" && address != "" {
			out[id] = strings.TrimRight(address, "/")
		}
	}
	return out
}

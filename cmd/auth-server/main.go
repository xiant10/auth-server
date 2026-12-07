// Command auth-server runs the t10 identity service.
package main

import (
	"auth-server/internal/telemetry"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"auth-server/internal/agents"
	"auth-server/internal/config"
	"auth-server/internal/db"
	"auth-server/internal/directory"
	"auth-server/internal/identity"
	"auth-server/internal/partners"
	"auth-server/internal/partners/builtin"
	"auth-server/internal/partners/oidc/fakeop"
	"auth-server/internal/roles"
	"auth-server/internal/server"
)

func main() {
	loadDocs()
	if err := run(); err != nil {
		slog.Error("auth-server stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	keys, err := loadKeys(cfg)
	if err != nil {
		return err
	}
	clients, err := identity.LoadClients(cfg.ClientsFile)
	if err != nil {
		return err
	}
	for _, c := range clients {
		if c.WeChatDemo && !cfg.DevMode {
			return fmt.Errorf("client %s: wechat_demo needs dev mode", c.ID)
		}
	}
	shutdownTelemetry, err := telemetry.Setup(ctx, cfg.OTLPEndpoint)
	if err != nil {
		return err
	}
	defer func() {
		flush, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdownTelemetry(flush); err != nil {
			slog.Warn("flush telemetry", "error", err)
		}
	}()
	runtimes, err := agents.LoadRuntimes(cfg.ClientsFile)
	if err != nil {
		return err
	}
	exchangers, err := agents.LoadExchangers(cfg.ClientsFile)
	if err != nil {
		return err
	}
	totpKey := cfg.TOTPKey
	if totpKey == nil {
		// Config only allows this in dev mode.
		slog.Warn("AUTH_TOTP_KEY unset: using a throwaway dev key, TOTP enrollment dies with this process")
		totpKey = make([]byte, 32)
		rand.Read(totpKey) // Never fails; see crypto/rand.
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}

	// Half the CPUs for hashing, so a login flood cannot starve everything else.
	// GOMAXPROCS follows a container's CPU limit, and NumCPU would count the node.
	hasher, err := identity.NewHasher(max(1, runtime.GOMAXPROCS(0)/2))
	if err != nil {
		return err
	}
	issuer := identity.NewIssuer(cfg.PublicURL, keys)
	dir := directory.NewService(pool)
	ids := identity.NewService(identity.Options{
		Pool: pool, Hasher: hasher, Issuer: issuer, Tenants: dir, Clients: clients,
		Region: cfg.DefaultRegion, TOTPKey: totpKey, Limits: identity.DefaultLimits(),
		Languages: cfg.Languages,
	})
	if appID, secret := cfg.WeChatAppID, cfg.WeChatAppSecret; appID != "" && secret != "" {
		ids.UseWeChat(identity.WeChatAPI{AppID: appID, Secret: secret, BaseURL: "https://api.weixin.qq.com", HTTP: &http.Client{Timeout: 5 * time.Second}}, appID)
	}
	for _, r := range runtimes {
		exists, err := ids.HasServiceAccount(ctx, r.Name)
		if err != nil {
			return err
		}
		// The voice runtime is needed only where LiveKit is: without it, voice is off.
		if !exists && !r.Optional && (!r.Voice || cfg.LiveKitEnabled()) {
			return fmt.Errorf("runtime %s has no service account: run authctl service-add --name %s", r.Name, r.Name)
		}
	}
	agentService := agents.NewService(pool, dir, issuer, agents.LiveKit{
		URL: cfg.LiveKitURL, APIKey: cfg.LiveKitAPIKey, APISecret: cfg.LiveKitAPISecret,
	}, runtimes)
	agentService.AllowExchange(exchangers)
	agentService.UseToolGateway(cfg.ToolGateway)
	catalog, err := roles.LoadCatalog(cfg.PermissionsDir)
	if err != nil {
		return err
	}
	roleService := roles.NewService(pool, catalog)
	if err := roleService.Sync(ctx); err != nil {
		return err
	}
	// Partner sign-in, when on: its adapters reach partners only through the
	// guarded client, and its secrets are sealed with the TOTP key.
	var partnerStore *partners.Store
	partnerClient := partners.NewClient(cfg.DevMode)
	if cfg.Partners {
		registry := builtin.Registry(partners.Env{Client: partnerClient, DevMode: cfg.DevMode})
		partnerStore = partners.NewStore(pool, totpKey, registry)
		slog.Info("partner sign-in on", "adapters", registry.Kinds())
	}
	var fakeOIDC http.Handler
	if cfg.FakeOIDC {
		op := fakeop.New(fakeOIDCClient, fakeOIDCSecret)
		op.SetIssuer(strings.TrimRight(cfg.PublicURL, "/") + "/dev/fake-oidc")
		fakeOIDC = op
		slog.Warn("AUTH_FAKE_OIDC=on: a fake OIDC provider signs anyone in at /dev/fake-oidc. Not for production",
			"issuer", op.Issuer(), "client_id", fakeOIDCClient)
	}
	srv := server.New(server.Deps{
		Pool:             pool,
		Identity:         ids,
		Directory:        dir,
		Agents:           agentService,
		Roles:            roleService,
		Issuer:           issuer,
		DevMode:          cfg.DevMode,
		WaivePlatformMFA: cfg.WaivePlatformMFA,
		SupportEmail:     cfg.SupportEmail,
		PublicURL:        cfg.PublicURL,
		ConsoleURL:       cfg.ConsoleURL,
		WorkbenchURL:     cfg.WorkbenchURL,
		AppURLs:          cfg.AppURLs,
		DefaultApp:       defaultApp(cfg.DefaultApp, catalog),
		TrustProxy:       cfg.TrustProxy,
		Partners:         partnerStore,
		PartnerClient:    partnerClient,
		FakeOIDC:         fakeOIDC,
	})
	go purgeLoop(ctx, ids, partnerStore)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           ownDocs.Wrap(srv.Handler()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	errs := make(chan error, 1)
	go func() { errs <- httpServer.ListenAndServe() }()
	if cfg.WaivePlatformMFA {
		slog.Warn("AUTH_WAIVE_PLATFORM_MFA=demo: platform and tenant admins act without a second factor. Not for production")
	}
	slog.Info("auth-server listening", "addr", cfg.ListenAddr, "issuer", cfg.PublicURL, "dev_mode", cfg.DevMode)

	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

// purgeLoop clears expired rows. Every replica runs it, which is harmless.
func purgeLoop(ctx context.Context, ids *identity.Service, partnerStore *partners.Store) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := ids.Purge(ctx); err != nil {
				slog.ErrorContext(ctx, "purge failed", "error", err)
			}
			if partnerStore != nil {
				if err := partnerStore.Purge(ctx); err != nil {
					slog.ErrorContext(ctx, "purge partners failed", "error", err)
				}
			}
		}
	}
}

func loadKeys(cfg config.Config) (*identity.KeySet, error) {
	var current, next *identity.SigningKey
	var err error
	if cfg.SigningKeyCurrent != "" {
		current, err = identity.ParseSigningKey(cfg.SigningKeyCurrent)
	} else {
		// Config only allows this in dev mode.
		slog.Warn("AUTH_SIGNING_KEY_CURRENT unset: using a throwaway dev key, tokens die with this process")
		current, err = identity.GenerateSigningKey()
	}
	if err != nil {
		return nil, fmt.Errorf("current signing key: %w", err)
	}
	if cfg.SigningKeyNext != "" {
		if next, err = identity.ParseSigningKey(cfg.SigningKeyNext); err != nil {
			return nil, fmt.Errorf("next signing key: %w", err)
		}
	}
	return identity.NewKeySet(current, next), nil
}

// The dev fake OIDC provider's client. It signs anyone in, so its secret
// protects nothing; it's fixed so a dev partner can be registered with it.
const (
	fakeOIDCClient = "t10-dev"
	fakeOIDCSecret = "fake-oidc-secret"
)

// defaultApp is AUTH_DEFAULT_APP if the catalog has an app for it. Otherwise it
// warns and leaves it unset, so a typo never stops sign-in.
func defaultApp(id string, catalog *roles.Catalog) string {
	if id == roles.StartWorkbench {
		return ""
	}
	if !catalog.ValidStartApp(id) {
		slog.Warn("AUTH_DEFAULT_APP names no module with an app; people start in Workbench", "module", id)
		return ""
	}
	return id
}

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/senthilnasa/mailvex/api"
	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/audit"
	"github.com/senthilnasa/mailvex/core/config"
	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/dns"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/repository"
	"github.com/senthilnasa/mailvex/core/storage"
	"github.com/senthilnasa/mailvex/core/webhooks"
	"github.com/senthilnasa/mailvex/smtp"
	"github.com/senthilnasa/mailvex/worker"
)

// AllInOneSupervisor coordinates all Mailvex services in a single process for homelab and edge deployments (§28)
type AllInOneSupervisor struct {
	repo           repository.Repository
	store          storage.Storage
	apiServer      *api.Server
	httpSrv        *http.Server
	smtpServer     *smtp.Server
	smtpBackend    *smtp.Backend
	smtpHost       string
	inboundAddr    string
	inboundServer  *smtp.Server
	deliveryWorker *worker.DeliveryWorker
	logger         *slog.Logger
	stopWkChan     chan struct{}
}

func NewAllInOneSupervisor(repo repository.Repository, store storage.Storage, logger *slog.Logger, smtpAddr string) *AllInOneSupervisor {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	// The master key from MVX_MASTER_KEY (or MVX_KEK); the development key only when none is set
	// outside production. It encrypts tenant keys and roots every token-signing secret.
	kekBytes := []byte("mailvex-homelab-32byte-masterkek")
	if cfg, err := config.Load(); err == nil && len(cfg.MasterKey) == 32 {
		kekBytes = cfg.MasterKey
	}
	crypto.SetPlatformSecret(kekBytes)
	enc, _ := crypto.NewEnvelopeEncryption(kekBytes)
	auditSvc := audit.NewService(repo)

	apiSrv := api.NewServer(repo, auditSvc, enc, logger)
	dnsEngine := dns.NewEngine(dns.NewSystemResolver())
	apiSrv.SetDNSEngine(dnsEngine)

	ingestEngine := core.NewIngestionEngine(repo, store)
	apiSrv.SetIngestEngine(ingestEngine, store)

	// SMTP Ingestion Edge
	if smtpAddr == "" {
		smtpAddr = ":2525"
	}
	platformHost := os.Getenv("MVX_PLATFORM_HOST")
	if platformHost == "" {
		platformHost = "mailvex.local"
	}
	bounceDomain := os.Getenv("MVX_BOUNCE_DOMAIN")

	smtpBackend := smtp.NewBackend(repo, ingestEngine)
	smtpServer := smtp.NewServer(smtpAddr, platformHost, smtpBackend)

	// Outbound Delivery Worker
	router := worker.NewRouter(repo, "homelab-node")
	resolver := worker.NewDNSMXResolver(10 * time.Minute)
	rules, _ := repo.ListBounceRules(context.Background())
	classifier := worker.NewClassifier(rules)

	smartHost, smartHostPass, err := worker.SmartHostFromEnv(os.Getenv)
	if err != nil {
		logger.Error("invalid relay settings", "error", err)
		os.Exit(1)
	}
	workerCfg := worker.WorkerConfig{
		NodeID:          "homelab-node",
		PlatformHost:    platformHost,
		BounceDomain:    bounceDomain,
		DefaultPort:     25,
		ShutdownGrace:   10 * time.Second,
		TrackingBaseURL: trackingBaseURL(),

		CustomTrackingDomains: strings.EqualFold(os.Getenv("MVX_TRACKING_CUSTOM_DOMAINS"), "true"),
		SmartHost:             smartHost,
		SmartHostPassword:     smartHostPass,
	}
	if smartHost != nil {
		logger.Info("outbound mail goes through a relay", "host", smartHost.Host, "port", smartHost.Port, "tls", smartHost.TLSMode)
	}
	deliveryWorker := worker.NewDeliveryWorker(repo, store, router, resolver, classifier, workerCfg)
	deliveryWorker.SetEncryption(enc)
	deliveryWorker.SetWebhookDispatcher(webhooks.NewDispatcher(repo, nil))
	if !worker.TrackingAvailable(workerCfg.TrackingBaseURL) {
		logger.Warn("open/click tracking is off: set MVX_TRACKING_URL or MVX_APP_URL to the public https address of this server", "url", workerCfg.TrackingBaseURL)
	}

	sup := &AllInOneSupervisor{
		repo:           repo,
		store:          store,
		apiServer:      apiSrv,
		smtpServer:     smtpServer,
		smtpBackend:    smtpBackend,
		smtpHost:       platformHost,
		deliveryWorker: deliveryWorker,
		logger:         logger,
		stopWkChan:     make(chan struct{}),
	}

	// First start only: a persisted install already has its tenant, keys and admin. Seeding again
	// would add a second tenant key (making DKIM keys sealed with the first unreadable).
	if done, _ := repo.GetSetting(context.Background(), "setup_completed"); done == "true" {
		return sup
	}
	seedHomelab(repo, enc)
	return sup
}

// trackingBaseURL is the public address open/click links and unsubscribe links point at.
func trackingBaseURL() string {
	if u := strings.TrimSpace(os.Getenv("MVX_TRACKING_URL")); u != "" {
		return u
	}
	return os.Getenv("MVX_APP_URL")
}

// SetInboundAddr makes the supervisor also accept mail from the internet (bounces, complaints,
// inbound routes) on addr, normally ":25". Empty turns it off.
func (s *AllInOneSupervisor) SetInboundAddr(addr string) {
	s.inboundAddr = addr
}

func seedHomelab(repo repository.Repository, enc *crypto.EnvelopeEncryption) {
	// Pre-seed default platform administrator credentials for immediate access
	adminEmail := os.Getenv("ADMIN_EMAIL")
	if adminEmail == "" {
		adminEmail = "admin@example.com"
	}
	adminEmail = strings.ToLower(strings.TrimSpace(adminEmail))
	// Without ADMIN_PASSWORD (12+ characters) the admin gets a random password nobody knows: set it
	// with POST /v1/auth/reset-admin (docs/deployment.md). The old fixed default is public.
	adminPass := os.Getenv("ADMIN_PASSWORD")
	if len(adminPass) < 12 || adminPass == "Password123!" {
		adminPass, _, _ = crypto.GenerateSessionToken()
	}
	orgID := "org_default"
	_ = repo.CreateOrganization(context.Background(), &domain.Organization{
		ID:        orgID,
		Name:      "Default Organization",
		Slug:      "default-org",
		Status:    "active",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	})
	tenantID := "tenant_default"
	_ = repo.CreateTenant(context.Background(), &domain.Tenant{
		ID:             tenantID,
		OrganizationID: orgID,
		Name:           "Production",
		Slug:           "production",
		Environment:    "live",
		Status:         "active",
		CreatedAt:      time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	})
	if dek, err := enc.GenerateDEK(); err == nil {
		if encDEK, err := enc.EncryptDEK(dek); err == nil {
			_ = repo.SaveTenantKey(context.Background(), &domain.TenantKey{
				ID:           crypto.NewULID(crypto.PrefixAPIKey),
				TenantID:     tenantID,
				KeyVersion:   1,
				EncryptedDEK: encDEK,
				KEKVersion:   "v1",
				CreatedAt:    time.Now().UTC(),
			})
		}
	}
	adminHash, _ := crypto.HashPassword(adminPass)
	adminUser := &domain.User{
		ID:              "user_platform_admin",
		OrganizationID:  orgID,
		Email:           adminEmail,
		PasswordHash:    adminHash,
		Status:          "active",
		IsPlatformAdmin: true,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}
	_ = repo.CreateUser(context.Background(), adminUser)
	_ = repo.AddTenantMembership(context.Background(), &domain.TenantMembership{
		ID:        "mem_platform_admin",
		TenantID:  tenantID,
		UserID:    adminUser.ID,
		RoleID:    "role_tenant_owner",
		CreatedAt: time.Now().UTC(),
	})
	_ = repo.SetSetting(context.Background(), "setup_completed", "true")
}

func (s *AllInOneSupervisor) Start(ctx context.Context, apiAddr string) error {
	if apiAddr == "" {
		apiAddr = ":8080"
	}

	s.logger.Info("Starting Mailvex All-in-One Process Supervisor", "api_addr", apiAddr, "profile", "homelab")

	// 1. Start HTTP API
	s.httpSrv = &http.Server{
		Addr:    apiAddr,
		Handler: s.apiServer.Handler(),
	}
	go func() {
		if err := s.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			s.logger.Error("API Server failed", "error", err)
		}
	}()

	// 2. Start SMTP Inbound Edge
	go func() {
		if err := s.smtpServer.ListenAndServe(); err != nil {
			s.logger.Error("SMTP Edge listener closed", "error", err)
		}
	}()

	// 2b. Public inbound MX (port 25): where bounces, complaints and inbound mail arrive
	if s.inboundAddr != "" && s.smtpBackend != nil {
		s.inboundServer = smtp.NewServer(s.inboundAddr, s.smtpHost, s.smtpBackend)
		go func() {
			if err := s.inboundServer.ListenAndServe(); err != nil {
				s.logger.Error("SMTP inbound (MX) listener closed: bounces will not be received", "addr", s.inboundAddr, "error", err)
			}
		}()
	}

	// 3. Start Outbound Delivery Worker Loop
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopWkChan:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.deliveryWorker.ProcessOutboxBatch(ctx, 50)
			}
		}
	}()

	s.logger.Info("All Mailvex microservices initialized inside unified supervisor ✅",
		"http_api", apiAddr,
		"status", "running",
	)

	return nil
}

func (s *AllInOneSupervisor) Stop(ctx context.Context) error {
	s.logger.Info("Stopping Mailvex All-in-One Supervisor gracefully...")

	close(s.stopWkChan)

	if s.smtpServer != nil {
		_ = s.smtpServer.Close()
	}
	if s.inboundServer != nil {
		_ = s.inboundServer.Close()
	}
	if s.httpSrv != nil {
		_ = s.httpSrv.Shutdown(ctx)
	}

	s.logger.Info("Mailvex All-in-One Supervisor stopped cleanly.")
	return nil
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if _, err := config.Load(); err != nil {
		logger.Error("Configuration error", "error", err)
		os.Exit(1)
	}

	// State and message bodies live under MVX_DATA_DIR (the compose volume), so a restart keeps
	// domains, keys, users and queued mail.
	dataDir := os.Getenv("MVX_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/mailvex"
	}
	var repo repository.Repository
	if prepo, err := repository.NewPersistentMemoryRepository(dataDir); err == nil {
		repo = prepo
		defer prepo.Close()
	} else {
		logger.Warn("Persistent state unavailable, keeping state in memory only", "dir", dataDir, "error", err)
		repo = repository.NewMemoryRepository()
	}
	var store storage.Storage = storage.NewMemoryStorage()
	if fs, err := storage.NewFSStorage(filepath.Join(dataDir, "storage")); err == nil {
		store = fs
	}

	smtpPort := os.Getenv("SMTP_PORT")
	if smtpPort == "" {
		smtpPort = "2525"
	}

	supervisor := NewAllInOneSupervisor(repo, store, logger, ":"+smtpPort)
	inboundPort := os.Getenv("MVX_SMTP_INBOUND_PORT")
	if inboundPort == "" {
		inboundPort = "25"
	}
	if inboundPort != "0" && inboundPort != smtpPort {
		supervisor.SetInboundAddr(":" + inboundPort)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	apiPort := os.Getenv("PORT")
	if apiPort == "" {
		apiPort = "8080"
	}

	if err := supervisor.Start(ctx, ":"+apiPort); err != nil {
		logger.Error("Failed to start supervisor", "error", err)
		os.Exit(1)
	}

	// Trap termination signals
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM, syscall.SIGINT)

	sig := <-sigChan
	logger.Info("Received termination signal", "signal", sig.String())

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := supervisor.Stop(shutdownCtx); err != nil {
		logger.Error("Error during shutdown", "error", err)
	}
	fmt.Println("Mailvex shutdown complete.")
}

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/senthilnasa/mailvex/core/config"
	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/logger"
	"github.com/senthilnasa/mailvex/core/repository"
	"github.com/senthilnasa/mailvex/core/storage"
	"github.com/senthilnasa/mailvex/core/webhooks"
	"github.com/senthilnasa/mailvex/worker"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		os.Exit(1)
	}

	appLogger := logger.New(cfg.LogLevel, cfg.LogRedactEmail)
	appLogger.Info("Starting Mailvex Outbound Delivery Worker...",
		"profile", cfg.Profile,
		"env", cfg.AppEnv,
	)

	crypto.SetPlatformSecret(cfg.MasterKey)

	// Initialize Envelope Encryption with master KEK
	_, err = crypto.NewEnvelopeEncryption(cfg.MasterKey)
	if err != nil {
		appLogger.Error("failed to initialize envelope encryption", "error", err)
		os.Exit(1)
	}

	// Mailvex keeps its state in the API process (an in-memory store saved to MVX_DATA_DIR), and
	// that process already runs the delivery worker. A separate worker process would start with an
	// empty store of its own, never see a queued message, and report itself healthy while doing
	// nothing. Refuse to start unless explicitly asked to run against its own private store.
	if !strings.EqualFold(os.Getenv("MVX_WORKER_STANDALONE"), "true") {
		appLogger.Error("mailvex-worker cannot run as a separate process yet: delivery runs inside mailvex-api " +
			"(and the all-in-one image), which share no queue with this process. Remove this service; " +
			"set MVX_WORKER_STANDALONE=true only for development against an empty store.")
		os.Exit(2)
	}
	repo := repository.NewMemoryRepository()
	store := storage.NewMemoryStorage()

	// Router and MX Resolver
	router := worker.NewRouter(repo, "node-1")
	resolver := worker.NewDNSMXResolver(10 * time.Minute)

	rules, _ := repo.ListBounceRules(context.Background())
	classifier := worker.NewClassifier(rules)

	smartHost, smartHostPass, err := worker.SmartHostFromEnv(os.Getenv)
	if err != nil {
		appLogger.Error("invalid relay settings", "error", err)
		os.Exit(1)
	}
	workerCfg := worker.WorkerConfig{
		NodeID:          "node-1",
		PlatformHost:    cfg.SMTPHostname,
		BounceDomain:    "bounce." + cfg.SMTPHostname,
		DefaultPort:     25,
		ShutdownGrace:   30 * time.Second,
		TrackingBaseURL: cfg.TrackingURL,

		SmartHost:         smartHost,
		SmartHostPassword: smartHostPass,
	}

	deliveryWorker := worker.NewDeliveryWorker(repo, store, router, resolver, classifier, workerCfg)
	deliveryWorker.SetWebhookDispatcher(webhooks.NewDispatcher(repo, nil))

	// Background worker processing loop
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !deliveryWorker.IsDraining() {
					_, _ = deliveryWorker.ProcessOutboxBatch(ctx, 50)
				}
			}
		}
	}()

	appLogger.Info("Mailvex Worker ready and consuming delivery jobs.")

	// Handle graceful drain on SIGINT / SIGTERM (§15.3)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	appLogger.Info("SIGTERM received, initiating graceful drain...")
	cancel()
	drained := deliveryWorker.Drain(30 * time.Second)
	if drained {
		appLogger.Info("Worker drained successfully. Exiting.")
	} else {
		appLogger.Warn("Worker drain timed out. Exiting.")
	}
	os.Exit(0)
}

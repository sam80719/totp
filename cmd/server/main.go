package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"totp-login/internal/config"
	"totp-login/internal/db"
	"totp-login/internal/security"
	"totp-login/internal/store"
	"totp-login/internal/web"
	"totp-login/migrations"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	database, err := db.Open(ctx, cfg.DBDSN)
	if err != nil {
		log.Fatalf("db: %v", err)
	}
	defer database.Close()
	if err := db.Migrate(ctx, database, migrations.FS); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	c, err := security.NewCipher(cfg.EncKey)
	if err != nil {
		log.Fatalf("cipher: %v", err)
	}
	repo := store.NewMySQL(database)
	captchaStore := &store.CaptchaStore{DB: database, TTL: 5 * time.Minute}
	srv, err := web.New(repo, captchaStore, c, web.Options{Issuer: cfg.TOTPIssuer, CookieSecure: cfg.CookieSecure})
	if err != nil {
		log.Fatalf("web: %v", err)
	}
	srv.StartCleanup(ctx)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		log.Printf("listening on %s", cfg.ListenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
}

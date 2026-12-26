package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/buildinfo"
	"github.com/teamvault/teamvault/internal/server"
)

func main() {
	addr := flag.String("addr", envOr("TEAMVAULT_ADDR", ":8080"), "listen address")
	dataDir := flag.String("data", envOr("TEAMVAULT_DATA_DIR", "./data"), "data directory")
	showVersion := flag.Bool("version", false, "print version and exit")
	checkHealth := flag.Bool("healthcheck", false, "ask the running server whether it is healthy and exit")
	restoreFile := flag.String("restore", "", "rebuild a lost instance from this encrypted backup (.tvsnap) in an empty data directory and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("%s %s (%s)\n", buildinfo.Product, buildinfo.Version, buildinfo.Commit)
		fmt.Printf("Developer: %s\n", buildinfo.Developer)
		return
	}

	log.SetFlags(0)
	if *checkHealth {
		if err := healthcheck(*addr); err != nil {
			log.Fatalf("unhealthy: %v", err)
		}
		return
	}
	restrictUmask()
	if *restoreFile != "" {
		at, err := bootstrap.Restore(bootstrap.Options{DataDir: *dataDir}, *restoreFile)
		if err != nil {
			log.Fatalf("restore failed: %v", err)
		}
		log.Printf("restored the state of %s, configuration included. Start the server now.", at.Format(time.RFC3339))
		return
	}
	app, err := bootstrap.Run(bootstrap.Options{DataDir: *dataDir})
	if err != nil {
		log.Fatalf("bootstrap failed: %v", err)
	}
	defer app.Vault.Close()

	api := server.New(app)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	fmt.Printf("%s %s listening on %s (initialized=%v)\n", buildinfo.Product, buildinfo.Version, *addr, app.Config.Initialized)
	if bp := os.Getenv("TEAMVAULT_BASE_PATH"); strings.TrimSpace(bp) != "" && strings.TrimSpace(bp) != "/" {
		fmt.Printf("public base path: %s (set behind reverse proxy without URI strip)\n", strings.TrimSuffix(strings.TrimSpace(bp), "/"))
	}
	if u, err := server.EnvPublicURL(); err != nil {
		log.Println("WARN: TEAMVAULT_PUBLIC_URL is ignored, it must be a full address such as https://vault.example.com")
	} else if u != "" {
		fmt.Printf("public URL: %s (TEAMVAULT_PUBLIC_URL)\n", u)
	}
	if server.TrustForwardedEnabled() {
		log.Println("WARN: TEAMVAULT_TRUST_FORWARDED is enabled — only use behind a trusted reverse proxy")
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Println(err)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"portscanner/internal/scanner"
	"portscanner/internal/server"
	"portscanner/internal/store"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address for the dashboard")
	dbPath := flag.String("db", defaultDBPath(), "path to the SQLite scan history database")
	flag.Parse()

	db, err := store.Open(*dbPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer db.Close()

	engine := scanner.NewEngine()
	srv := server.New(db, engine)
	httpServer := server.NewHTTPServer(*addr, srv)

	go func() {
		log.Printf("portscanner dashboard listening on http://%s", *addr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
}

func defaultDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "scans.db"
	}
	dir := filepath.Join(home, ".portscanner")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "scans.db"
	}
	return filepath.Join(dir, "scans.db")
}

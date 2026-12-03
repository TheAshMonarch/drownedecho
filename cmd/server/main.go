package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/server"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/shell"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

func buildServerMux(worldPath, webDir string, cfg server.Config) (*http.ServeMux, *server.Handler, error) {
	data, err := os.ReadFile(worldPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read world manifest %q: %w", worldPath, err)
	}
	base, err := vfs.LoadWorldYAML(data)
	if err != nil {
		return nil, nil, fmt.Errorf("parse world manifest %q: %w", worldPath, err)
	}
	info, err := os.Stat(webDir)
	if err != nil {
		return nil, nil, fmt.Errorf("stat web directory %q: %w", webDir, err)
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("web path %q is not a directory", webDir)
	}

	runner := shell.NewWorldSessionRunner(base)
	terminal := server.NewHandler(runner, cfg)

	mux := http.NewServeMux()
	mux.Handle("/ws", terminal)
	mux.Handle("/", http.FileServer(http.Dir(webDir)))
	return mux, terminal, nil
}

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	world := flag.String("world", "worlds/act1.yaml", "path to YAML world manifest")
	webDir := flag.String("web", "web", "path to static web assets directory")
	flag.Parse()

	mux, terminal, err := buildServerMux(*world, *webDir, server.Config{})
	if err != nil {
		log.Fatalf("startup failed: %v", err)
	}

	httpServer := &http.Server{Addr: *addr, Handler: mux}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		terminal.Shutdown()
		_ = httpServer.Shutdown(context.Background())
	}()

	log.Printf("Echoes of the Drowned listening on %s (world: %s, web: %s)", *addr, *world, *webDir)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

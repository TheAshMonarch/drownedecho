package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/server"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/shell"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

func buildServerMux(worldPath, worldsDir, webDir string, cfg server.Config) (*http.ServeMux, *server.Handler, error) {
	var worldPaths []string
	if worldPath != "" {
		worldPaths = []string{worldPath}
	} else {
		entries, err := os.ReadDir(worldsDir)
		if err != nil {
			return nil, nil, fmt.Errorf("read worlds directory %q: %w", worldsDir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			ext := filepath.Ext(entry.Name())
			if ext == ".yaml" || ext == ".yml" {
				worldPaths = append(worldPaths, filepath.Join(worldsDir, entry.Name()))
			}
		}
	}
	if len(worldPaths) == 0 {
		return nil, nil, fmt.Errorf("no YAML world manifests found")
	}
	worlds := make([]*vfs.BaseWorld, 0, len(worldPaths))
	for _, p := range worldPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, fmt.Errorf("read world manifest %q: %w", p, err)
		}
		world, err := vfs.LoadWorldYAML(data)
		if err != nil {
			return nil, nil, fmt.Errorf("parse world manifest %q: %w", p, err)
		}
		worlds = append(worlds, world)
	}
	info, err := os.Stat(webDir)
	if err != nil {
		return nil, nil, fmt.Errorf("stat web directory %q: %w", webDir, err)
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("web path %q is not a directory", webDir)
	}

	runner, err := shell.NewScenarioCatalog(worlds)
	if err != nil {
		return nil, nil, fmt.Errorf("create scenario catalog: %w", err)
	}
	terminal := server.NewHandler(runner, cfg)

	mux := http.NewServeMux()
	mux.Handle("/ws", terminal)
	mux.HandleFunc("/api/scenarios", terminal.HandleScenarios)
	mux.HandleFunc("/api/evaluate", terminal.HandleEvaluate)
	mux.Handle("/", http.FileServer(http.Dir(webDir)))
	return mux, terminal, nil
}

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	world := flag.String("world", "", "path to a single YAML world manifest")
	worldsDir := flag.String("worlds", "worlds", "directory containing YAML world manifests")
	webDir := flag.String("web", "web", "path to static web assets directory")
	flag.Parse()

	mux, terminal, err := buildServerMux(*world, *worldsDir, *webDir, server.Config{})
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

	log.Printf("Echoes of the Drowned listening on %s (worlds: %s, world: %s, web: %s)", *addr, *worldsDir, *world, *webDir)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/server"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/shell"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	world := flag.String("world", "worlds/act1.yaml", "world manifest path (reserved for shell integration)")
	flag.Parse()
	data, err := os.ReadFile(*world)
	if err != nil {
		log.Fatalf("load world: %v", err)
	}
	base, err := vfs.LoadWorldYAML(data)
	if err != nil {
		log.Fatalf("parse world: %v", err)
	}
	mux := http.NewServeMux()
	runner := shell.SessionRunner{NewFS: func(string) vfs.FileSystem { return vfs.NewSession(base) }}
	terminal := server.NewHandler(runner, server.Config{})
	mux.Handle("/ws", terminal)
	mux.Handle("/", http.FileServer(http.Dir("web")))
	httpServer := &http.Server{Addr: *addr, Handler: mux}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); terminal.Shutdown(); _ = httpServer.Shutdown(context.Background()) }()
	log.Printf("Echoes of the Drowned listening on %s (world: %s)", *addr, *world)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

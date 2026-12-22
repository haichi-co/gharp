// Command gharp-ghapi runs the reference GitHub API mediator.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gharp.local/admissionproof/ghapi"
	"gharp.local/admissionproof/ghrepo"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "mediator failed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logs io.Writer) error {
	flags := flag.NewFlagSet("gharp-ghapi", flag.ContinueOnError)
	flags.SetOutput(logs)
	allowlistFile := flags.String("allowlist", "", "the broker's allowlist.json (required)")
	address := flags.String("listen", "", "127.0.0.1:port, [::1]:port or unix:/absolute/path (required)")
	keyFile := flags.String("key-file", "", "App private key file")
	keyEnv := flags.String("key-env", "", "App private key variable (default "+ghapi.DefaultKeyEnv+" without -key-file)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *allowlistFile == "" || *address == "" {
		return errors.New("-allowlist and -listen are required, with no positional arguments")
	}
	if *keyFile == "" && *keyEnv == "" {
		*keyEnv = ghapi.DefaultKeyEnv
	}
	f, err := os.Open(*allowlistFile)
	if err != nil {
		return err
	}
	allowlist, err := ghrepo.ParseAllowlist(f)
	f.Close()
	if err != nil {
		return err
	}
	key, err := ghapi.LoadKey(*keyFile, *keyEnv)
	if err != nil {
		return err
	}
	mediator, err := ghapi.New(ghapi.Config{AppID: allowlist.AppID, Owner: allowlist.AllowsOwner, Repo: allowlist.AllowsName, Key: key, Logger: slog.New(slog.NewTextHandler(logs, nil))})
	if err != nil {
		return err
	}
	listener, err := ghapi.Listen(*address)
	if err != nil {
		return err
	}
	server := mediator.Server()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		drain, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(drain)
	}()
	if err = server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	return nil
}

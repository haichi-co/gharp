// Command gharp-ghapi runs the reference GitHub API mediator and, when
// -fallback-config is set, the timer that moves overdue jobs (package fallback).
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

	"gharp.local/admissionproof/fallback"
	"gharp.local/admissionproof/ghapi"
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
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if len(args) > 0 && args[0] == "fallback" {
		return fallbackCommand(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "budget" {
		return budgetCommand(ctx, args[1:], os.Stdout)
	}
	flags := flag.NewFlagSet("gharp-ghapi", flag.ContinueOnError)
	flags.SetOutput(logs)
	allowlistFile := flags.String("allowlist", "", "the broker's allowlist.json (required)")
	address := flags.String("listen", "", "127.0.0.1:port, [::1]:port or unix:/absolute/path (required)")
	keyFile := flags.String("key-file", "", "App private key file")
	keyEnv := flags.String("key-env", "", "App private key variable (default "+ghapi.DefaultKeyEnv+" without -key-file)")
	fallbackConfig := flags.String("fallback-config", "", "fallback timer config; the timer is off without it")
	fallbackState := flags.String("fallback-state", "", "fallback timer state file (required with -fallback-config)")
	budgetToken := flags.String("budget-token-file", "", "the personal account's token for its usage report ([budget]); may be empty")
	slotURL := flags.String("slot-url", "", "the broker's slot endpoint; registration tokens are refused while the slot is held")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *allowlistFile == "" || *address == "" {
		return errors.New("-allowlist and -listen are required, with no positional arguments")
	}
	if *keyFile == "" && *keyEnv == "" {
		*keyEnv = ghapi.DefaultKeyEnv
	}
	if (*fallbackConfig == "") != (*fallbackState == "") {
		return errors.New("-fallback-config and -fallback-state go together")
	}
	allowlist, err := readAllowlist(*allowlistFile)
	if err != nil {
		return err
	}
	key, err := ghapi.LoadKey(*keyFile, *keyEnv)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	var slotFree func(context.Context) bool
	if *slotURL != "" {
		if slotFree, err = ghapi.SlotFree(*slotURL); err != nil {
			return err
		}
	}
	mediator, err := ghapi.New(ghapi.Config{AppID: allowlist.AppID, Owner: allowlist.AllowsOwner, Repo: allowlist.AllowsName, Key: key, Logger: logger, SlotFree: slotFree})
	if err != nil {
		return err
	}
	listener, err := ghapi.Listen(*address)
	if err != nil {
		return err
	}
	if *fallbackConfig != "" {
		timer, err := fallback.New(fallback.Options{Allowlist: allowlist, Key: key, ConfigPath: *fallbackConfig, StatePath: *fallbackState, Logger: logger, BudgetTokenFile: *budgetToken})
		if err != nil {
			// The manager's reads must not depend on the timer.
			logger.Error("fallback timer is off: it could not start", "error", err)
		} else {
			done := make(chan struct{})
			go func() {
				defer close(done)
				timer.Run(ctx)
			}()
			defer func() {
				cancel()
				<-done
				_ = timer.Close()
			}()
		}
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

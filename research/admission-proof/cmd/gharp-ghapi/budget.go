package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"gharp.local/admissionproof/fallback"
	"gharp.local/admissionproof/ghapi"
)

const budgetUsage = "use: gharp-ghapi budget status [-state file] | budget plan|undo [-key-file file] [-budget-token-file file] [-config file] [-allowlist file]"

// budgetCommand serves the subcommands of the [budget] feature. Only undo writes.
func budgetCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(budgetUsage)
	}
	flags := flag.NewFlagSet("gharp-ghapi budget "+args[0], flag.ContinueOnError)
	flags.SetOutput(out)
	switch args[0] {
	case "status":
		stateFile := flags.String("state", "/var/lib/gharp-ghapi/fallback.db", "fallback state")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New(budgetUsage)
		}
		if _, err := os.Stat(*stateFile); err != nil {
			return err
		}
		store, err := fallback.OpenStore(*stateFile)
		if err != nil {
			return err
		}
		defer store.Close()
		return fallback.BudgetReport(out, store, time.Now())
	case "plan", "undo":
		keyFile := flags.String("key-file", "/etc/gharp/secrets/app.pem", "App private key file")
		tokenFile := flags.String("budget-token-file", "/etc/gharp/secrets/budget-token", "the personal account's token file")
		configFile := flags.String("config", "/etc/gharp/fallback.toml", "fallback config")
		allowlistFile := flags.String("allowlist", "/etc/gharp/allowlist.json", "the broker's allowlist")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New(budgetUsage)
		}
		allowlist, err := readAllowlist(*allowlistFile)
		if err != nil {
			return err
		}
		key, err := ghapi.LoadKey(*keyFile, "")
		if err != nil {
			return err
		}
		options := fallback.Options{Allowlist: allowlist, Key: key, ConfigPath: *configFile, BudgetTokenFile: *tokenFile}
		if args[0] == "plan" {
			return fallback.BudgetPlan(ctx, options, out)
		}
		return fallback.BudgetUndo(ctx, options, out)
	}
	return errors.New(budgetUsage)
}

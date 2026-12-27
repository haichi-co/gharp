package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"gharp.local/admissionproof/fallback"
	"gharp.local/admissionproof/ghrepo"
)

const fallbackUsage = "use: gharp-ghapi fallback check [-config file] [-allowlist file] [-repo owner/name] | fallback status [-state file]"

// fallbackCommand serves the two read-only subcommands of the fallback timer.
func fallbackCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(fallbackUsage)
	}
	flags := flag.NewFlagSet("gharp-ghapi fallback "+args[0], flag.ContinueOnError)
	flags.SetOutput(out)
	switch args[0] {
	case "check":
		configFile := flags.String("config", "/etc/gharp/fallback.toml", "fallback config")
		allowlistFile := flags.String("allowlist", "/etc/gharp/allowlist.json", "the broker's allowlist")
		repo := flags.String("repo", "", "show the rule for this owner/name")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New(fallbackUsage)
		}
		return check(out, *configFile, *allowlistFile, *repo)
	case "status":
		stateFile := flags.String("state", "/var/lib/gharp-ghapi/fallback.db", "fallback state")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New(fallbackUsage)
		}
		if _, err := os.Stat(*stateFile); err != nil {
			return err
		}
		store, err := fallback.OpenStore(*stateFile)
		if err != nil {
			return err
		}
		defer store.Close()
		return fallback.Report(out, store)
	}
	return errors.New(fallbackUsage)
}

func check(out io.Writer, configFile, allowlistFile, repo string) error {
	data, err := os.ReadFile(configFile)
	if err != nil {
		return err
	}
	config, err := fallback.Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", configFile, err)
	}
	allowlist, err := readAllowlist(allowlistFile)
	if err != nil {
		return fmt.Errorf("%s: %w", allowlistFile, err)
	}
	fmt.Fprintf(out, "%s is valid (dry_run = %v)\n", configFile, config.DryRun)
	if config.Budget.Enabled {
		fmt.Fprintln(out, "budget is enabled: the wait values below are not used; the action values are")
	}
	for _, warning := range fallback.Warnings(config, allowlist) {
		fmt.Fprintln(out, "WARNING:", warning)
	}
	show := func(label, name string) {
		r := config.For(name)
		fmt.Fprintf(out, "%s: wait %s (from %s), action %s (from %s)\n", label, r.Wait, r.WaitFrom, r.Action, r.ActionFrom)
	}
	if repo == "" {
		show("every other repository", "")
		for _, name := range config.Orgs() {
			show(name+"/*", name+"/")
		}
		for _, name := range config.Repos() {
			show(name, name)
		}
		return nil
	}
	if owner, name, ok := strings.Cut(repo, "/"); !ok || owner == "" || name == "" {
		return errors.New("-repo takes owner/name")
	}
	if !allowlist.AllowsName(repo) {
		fmt.Fprintf(out, "WARNING: %s is not on the allowlist, so gharp never touches it\n", repo)
	}
	show(repo, repo)
	return nil
}

func readAllowlist(path string) (ghrepo.Allowlist, error) {
	f, err := os.Open(path)
	if err != nil {
		return ghrepo.Allowlist{}, err
	}
	defer f.Close()
	return ghrepo.ParseAllowlist(f)
}

// Command gharp-agent runs the runtime agent on the runner host.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gharp.local/admissionproof/agentd"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "agent failed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logs io.Writer) error {
	flags := flag.NewFlagSet("gharp-agent", flag.ContinueOnError)
	flags.SetOutput(logs)
	configFile := flags.String("config", "", "non-secret JSON configuration (required)")
	provision := flags.Bool("provision", false, "create the configured agent journal, then exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *configFile == "" {
		return errors.New("-config is required, with no positional arguments")
	}
	config, err := agentd.LoadConfig(*configFile)
	if err != nil {
		return err
	}
	opts := agentd.Options{Log: logs}
	if *provision {
		return agentd.Provision(ctx, config, opts)
	}
	service, err := agentd.Start(ctx, config, opts)
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
	case err = <-service.Failed:
	}
	drain, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return errors.Join(err, service.Close(drain))
}

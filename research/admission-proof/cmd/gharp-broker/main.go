// Command gharp-broker runs the reference admission broker.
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

	"gharp.local/admissionproof/broker"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "broker failed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logs io.Writer) error {
	flags := flag.NewFlagSet("gharp-broker", flag.ContinueOnError)
	flags.SetOutput(logs)
	configFile := flags.String("config", "", "non-secret JSON configuration (required)")
	provision := flags.Bool("provision", false, "create the configured store, then exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *configFile == "" {
		return errors.New("-config is required, with no positional arguments")
	}
	config, err := broker.LoadConfig(*configFile)
	if err != nil {
		return err
	}
	if *provision {
		return broker.Provision(ctx, config)
	}
	service, err := broker.Start(ctx, config, broker.Options{Log: logs})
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

package main

import (
	"context"
	"os"
	"os/signal"

	"gharp.local/admissionproof/protocol"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	os.Exit(protocol.RunReconcilerCommand(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

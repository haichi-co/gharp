package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"gharp.local/admissionproof/protocol"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if protocol.RunLaunchCommand(ctx, os.Args[1:], os.Getenv) != nil {
		fmt.Fprintln(os.Stderr, "launch denied")
		os.Exit(1)
	}
}

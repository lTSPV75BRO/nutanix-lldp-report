//go:build windows

package main

import (
	"context"
	"os"
	"os/signal"
)

// Windows exposes Ctrl+C as os.Interrupt. SSH collection remains targeted at
// Linux hosts, but the launcher itself remains buildable and cancellable here.
func installSignalHandler(cancel context.CancelFunc) func() {
	signals := make(chan os.Signal, 2)
	done := make(chan struct{})
	signal.Notify(signals, os.Interrupt)
	go func() {
		select {
		case <-done:
			return
		case <-signals:
			logger.Info("Shutdown signal received; cancelling operations")
			cancel()
		}
		select {
		case <-done:
			return
		case <-signals:
			logger.Warn("Second signal received; exiting")
			os.Exit(1)
		}
	}()
	return func() {
		signal.Stop(signals)
		close(done)
	}
}

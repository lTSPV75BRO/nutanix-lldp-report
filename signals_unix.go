//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func installSignalHandler(cancel context.CancelFunc) func() {
	signals := make(chan os.Signal, 2)
	done := make(chan struct{})
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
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

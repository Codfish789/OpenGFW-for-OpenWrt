// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func watchReloadSignal(ctx context.Context, onReload func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				onReload()
			}
		}
	}()
}

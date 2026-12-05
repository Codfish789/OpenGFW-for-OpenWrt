// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

package main

import "context"

func watchReloadSignal(_ context.Context, _ func()) {}

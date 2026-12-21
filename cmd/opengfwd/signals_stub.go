// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//go:build windows

package main

import "context"

func watchReloadSignal(_ context.Context, _ func()) {}

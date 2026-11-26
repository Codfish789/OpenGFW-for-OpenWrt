// SPDX-License-Identifier: GPL-3.0-or-later

package modifier

// Modifier is a factory for packet-rewriting plugins (e.g., DNS sinkholing).
type Modifier interface {
	Name() string
	Compile(args map[string]any) (UDPModifier, error)
}

// UDPModifier rewrites a single UDP payload.
type UDPModifier interface {
	Rewrite(payload []byte) ([]byte, error)
}

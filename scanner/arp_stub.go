//go:build !linux && !darwin
// +build !linux,!darwin

package scanner

import (
	"context"
	"fmt"
)

// ScanNetwork ist ein Stub für nicht-Linux-Plattformen.
func (s *Scanner) ScanNetwork(ctx context.Context, progressCallback func()) ([]Host, error) {
	return nil, fmt.Errorf("ARP-Scanning ist auf dieser Plattform nicht unterstützt (verfügbar unter Linux und macOS). Auf anderen Systemen können Sie jedoch den Portscanner (Enter) für bekannte IPs nutzen.")
}

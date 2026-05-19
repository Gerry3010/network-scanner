//go:build !linux
// +build !linux

package scanner

import (
	"context"
	"fmt"
)

// ScanNetwork ist ein Stub für nicht-Linux-Plattformen.
func (s *Scanner) ScanNetwork(ctx context.Context, progressCallback func()) ([]Host, error) {
	return nil, fmt.Errorf("ARP-Scanning ist aktuell nur unter Linux unterstützt. Auf anderen Systemen können Sie jedoch den Portscanner (Enter) für bekannte IPs nutzen.")
}

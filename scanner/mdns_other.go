//go:build !darwin
// +build !darwin

package scanner

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/grandcat/zeroconf"
)

// mdnsBrowseTimeout ist das Zeitfenster pro Service-Typ.
const mdnsBrowseTimeout = 4 * time.Second

// DiscoverIoT nutzt mDNS, um Home-Automation-Geräte und andere Dienste zu finden
func (s *Scanner) DiscoverIoT(ctx context.Context) map[netip.Addr][]string {
	results := make(map[netip.Addr][]string)
	var mu sync.Mutex

	var wg sync.WaitGroup
	for _, serviceType := range serviceTypes {
		wg.Add(1)
		go func(st string) {
			defer wg.Done()

			// Jeder Service-Typ braucht einen eigenen Resolver: mehrere
			// gleichzeitige Browse-Aufrufe auf einem geteilten Resolver
			// stören sich gegenseitig und liefern dann gar kein Ergebnis
			// mehr - unabhängig davon, wie lange gewartet wird.
			resolver, err := zeroconf.NewResolver(nil)
			if err != nil {
				return
			}

			entries := make(chan *zeroconf.ServiceEntry)

			// Wir scannen für kurze Zeit parallel zum ARP-Scan
			subCtx, cancel := context.WithTimeout(ctx, mdnsBrowseTimeout)
			defer cancel()

			if err := resolver.Browse(subCtx, st, "local.", entries); err != nil {
				return
			}

			for entry := range entries {
				for _, ip := range entry.AddrIPv4 {
					if addr, ok := netip.AddrFromSlice(ip); ok {
						mu.Lock()
						desc := entry.ServiceInstanceName()
						// Wenn der Dienstname kryptisch ist, hängen wir den Service-Typ an
						if len(desc) < 3 || strings.Contains(desc, "-") {
							desc = fmt.Sprintf("%s (%s)", desc, st)
						}
						results[addr] = append(results[addr], desc)
						mu.Unlock()
					}
				}
			}
		}(serviceType)
	}
	wg.Wait()
	return results
}

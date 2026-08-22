//go:build darwin
// +build darwin

package scanner

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// srvRE matcht die SRV-Zeilen aus `dns-sd -Z`:
//
//	Wohnzimmer\032(2)._airplay._tcp   SRV   0 0 7000 Wohnzimmer-2.local. ; ...
var srvRE = regexp.MustCompile(`^(\S+)\s+SRV\s+\d+\s+\d+\s+\d+\s+(\S+)`)

// dnssdEscapeRE matcht die numerischen Escapes von dns-sd (Leerzeichen = \032).
var dnssdEscapeRE = regexp.MustCompile(`\\(\d{3})`)

const (
	// mdnsBrowseTimeout ist das Zeitfenster pro Service-Typ. dns-sd laeuft
	// bis zum Abbruch, deshalb ist der Timeout zugleich die Laufzeit.
	mdnsBrowseTimeout = 3 * time.Second
	// mdnsResolveTimeout gilt fuer die Aufloesung eines .local-Hostnamens.
	mdnsResolveTimeout = 1500 * time.Millisecond
)

// mdnsService ist ein per mDNS gefundener Dienst.
type mdnsService struct {
	instance string // z.B. "Wohnzimmer (2)._airplay._tcp"
	target   string // SRV-Ziel, z.B. "Wohnzimmer-2.local"
}

// DiscoverIoT nutzt mDNS, um Home-Automation-Geraete und andere Dienste zu finden.
//
// Unter macOS besetzt mDNSResponder Port 5353. Ein eigener mDNS-Client im
// User-Space (wie grandcat/zeroconf) bekommt die Antworten dadurch nur
// sporadisch ab - im Test lieferte er selbst mit 7s Wartezeit meist gar
// nichts, waehrend `dns-sd` dieselben Geraete in unter 3s fand. Deshalb wird
// hier Apples eigener Stack ueber das dns-sd-Werkzeug abgefragt.
func (s *Scanner) DiscoverIoT(ctx context.Context) map[netip.Addr][]string {
	results := make(map[netip.Addr][]string)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, serviceType := range serviceTypes {
		wg.Add(1)
		go func(st string) {
			defer wg.Done()

			for _, svc := range browseService(ctx, st) {
				for _, addr := range resolveLocalHost(ctx, svc.target) {
					mu.Lock()
					results[addr] = append(results[addr], svc.instance)
					mu.Unlock()
				}
			}
		}(serviceType)
	}

	wg.Wait()
	return results
}

// browseService fragt einen Service-Typ ab. `dns-sd -Z` liefert Instanz und
// SRV-Ziel in einem einzigen Aufruf; -B allein hätte für den Hostnamen noch
// ein zusätzliches -L je Instanz gebraucht.
func browseService(ctx context.Context, serviceType string) []mdnsService {
	cmdCtx, cancel := context.WithTimeout(ctx, mdnsBrowseTimeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, "/usr/bin/dns-sd", "-Z", serviceType, "local.")
	var out bytes.Buffer
	cmd.Stdout = &out

	// dns-sd laeuft bis es beendet wird - der Timeout ist der Normalfall,
	// der daraus resultierende Fehler wird bewusst ignoriert. Die bis dahin
	// gesammelte Ausgabe steht trotzdem im Puffer.
	_ = cmd.Run()

	var services []mdnsService
	for _, line := range strings.Split(out.String(), "\n") {
		m := srvRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}

		target := strings.TrimSuffix(m[2], ".")
		if target == "" {
			continue
		}

		services = append(services, mdnsService{
			instance: unescapeDNSSD(m[1]),
			target:   target,
		})
	}

	return services
}

// resolveLocalHost loest einen .local-Namen ueber den System-Resolver auf,
// der dafuer wiederum mDNSResponder befragt.
func resolveLocalHost(ctx context.Context, host string) []netip.Addr {
	lookupCtx, cancel := context.WithTimeout(ctx, mdnsResolveTimeout)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(lookupCtx, "ip4", host)
	if err != nil {
		return nil
	}

	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			if addr, ok := netip.AddrFromSlice(v4); ok {
				addrs = append(addrs, addr)
			}
		}
	}
	return addrs
}

// unescapeDNSSD ersetzt die numerischen Escapes von dns-sd durch das jeweilige
// Zeichen - Leerzeichen erscheinen dort etwa als "\032".
func unescapeDNSSD(s string) string {
	return dnssdEscapeRE.ReplaceAllStringFunc(s, func(match string) string {
		n, err := strconv.Atoi(match[1:])
		if err != nil || n > 255 {
			return match
		}
		return string(rune(n))
	})
}

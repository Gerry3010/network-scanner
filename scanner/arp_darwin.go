//go:build darwin
// +build darwin

package scanner

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// arpEntryRE matcht die Zeilen von `arp -an`, z.B.:
//
//	? (10.0.0.1) at 8:b6:57:6f:36:a6 on en0 ifscope [ethernet]
//	? (10.0.0.9) at (incomplete) on en0 ifscope [ethernet]
var arpEntryRE = regexp.MustCompile(`\(([0-9.]+)\) at (\S+) on ([a-zA-Z0-9]+)`)

const (
	// probeWorkers begrenzt die Anzahl paralleler Probes.
	probeWorkers = 64
	// probeTimeout gilt pro einzelnem Probe-Paket.
	probeTimeout = 200 * time.Millisecond
	// arpSettleDelay gibt dem Kernel Zeit, eingehende ARP-Replies zu verarbeiten.
	arpSettleDelay = 1500 * time.Millisecond
	// arpDiscardPort ist der Zielport der Probes (RFC 863 Discard).
	arpDiscardPort = "9"
)

// ScanNetwork ermittelt die Geräte im Zielnetz unter macOS.
//
// Anders als unter Linux gibt es hier keinen Raw-Socket-Zugriff über
// mdlayher/arp (AF_PACKET ist Linux-spezifisch). Stattdessen wird der
// ARP-Cache des Kernels aktiv befüllt: ein UDP-Write an jede IP zwingt den
// Netzwerk-Stack, vorher die MAC-Adresse per ARP aufzulösen. Ob der Host auf
// das UDP-Paket selbst antwortet, ist irrelevant — der ARP-Reply landet
// unabhängig davon im Cache, der anschließend ausgelesen wird.
//
// Vorteil dieses Wegs: er kommt ohne Root-Rechte aus.
func (s *Scanner) ScanNetwork(ctx context.Context, progressCallback func()) ([]Host, error) {
	localIPs, err := s.localIPv4s()
	if err != nil {
		return nil, err
	}

	// mDNS-Discovery parallel zum Sweep starten
	iotChan := make(chan map[netip.Addr][]string, 1)
	go func() {
		iotChan <- s.DiscoverIoT(ctx)
	}()

	progress := func() {
		if progressCallback != nil {
			progressCallback()
		}
	}

	// Zu probende Adressen sammeln; übersprungene zählen sofort als Fortschritt
	first := s.Target.Masked().Addr()
	last := lastAddr(s.Target)

	targets := make([]netip.Addr, 0)
	for addr := first; s.Target.Contains(addr); addr = addr.Next() {
		// Netz- und Broadcast-Adresse zählen nicht als Fortschritt, da sie
		// auch in IPCount() nicht enthalten sind.
		if addr == first || addr == last {
			if addr == last {
				break
			}
			continue
		}

		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || localIPs[addr] {
			progress()
			continue
		}

		targets = append(targets, addr)
	}

	// Sweep mit begrenzter Parallelität
	sem := make(chan struct{}, probeWorkers)
	var wg sync.WaitGroup

sweep:
	for _, addr := range targets {
		select {
		case <-ctx.Done():
			break sweep
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(a netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			probeHost(a)
			progress()
		}(addr)
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Auf verspätete ARP-Replies warten
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(arpSettleDelay):
	}

	discovered, err := s.readARPCache(ctx, localIPs)
	if err != nil {
		return nil, err
	}

	s.addLocalHost(discovered, localIPs)

	iotResults := <-iotChan
	return buildHosts(ctx, discovered, iotResults, localIPs), nil
}

// probeHost sendet ein einzelnes UDP-Byte an die Adresse, um die
// ARP-Auflösung durch den Kernel auszulösen. Fehler sind erwartbar und
// werden bewusst ignoriert — entscheidend ist der Seiteneffekt im ARP-Cache.
func probeHost(addr netip.Addr) {
	d := net.Dialer{Timeout: probeTimeout}
	conn, err := d.Dial("udp4", net.JoinHostPort(addr.String(), arpDiscardPort))
	if err != nil {
		return
	}
	defer conn.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(probeTimeout))
	_, _ = conn.Write([]byte{0})
}

// readARPCache liest den ARP-Cache und filtert ihn auf Einträge, die zum
// gescannten Interface und Zielnetz gehören.
func (s *Scanner) readARPCache(ctx context.Context, localIPs map[netip.Addr]bool) (map[netip.Addr]net.HardwareAddr, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	out, err := exec.CommandContext(cmdCtx, "/usr/sbin/arp", "-an").Output()
	if err != nil {
		return nil, fmt.Errorf("ARP-Cache konnte nicht gelesen werden: %w", err)
	}

	discovered := make(map[netip.Addr]net.HardwareAddr)
	for _, line := range strings.Split(string(out), "\n") {
		m := arpEntryRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		rawIP, rawMAC, iface := m[1], m[2], m[3]

		if iface != s.Interface.Name {
			continue
		}

		ip, err := netip.ParseAddr(rawIP)
		if err != nil || !s.Target.Contains(ip) || localIPs[ip] {
			continue
		}

		mac, ok := normalizeMAC(rawMAC)
		if !ok {
			continue
		}

		discovered[ip] = mac
	}

	return discovered, nil
}

// normalizeMAC wandelt die verkürzte macOS-Schreibweise (z.B. "8:b6:57:6f:36:a6")
// in eine gültige, nullaufgefüllte HardwareAddr um. `arp -an` lässt führende
// Nullen weg, was net.ParseMAC ablehnen würde und den OUI-Prefix für die
// Hersteller-Erkennung verfälscht. Unvollständige Einträge ("(incomplete)")
// und die Broadcast-Adresse werden verworfen.
func normalizeMAC(raw string) (net.HardwareAddr, bool) {
	parts := strings.Split(raw, ":")
	if len(parts) != 6 {
		return nil, false
	}

	for i, p := range parts {
		if len(p) == 0 || len(p) > 2 {
			return nil, false
		}
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}

	normalized := strings.ToLower(strings.Join(parts, ":"))
	if normalized == "ff:ff:ff:ff:ff:ff" || normalized == "00:00:00:00:00:00" {
		return nil, false
	}

	mac, err := net.ParseMAC(normalized)
	if err != nil {
		return nil, false
	}
	return mac, true
}

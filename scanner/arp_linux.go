//go:build linux
// +build linux

package scanner

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mdlayher/arp"
)

// ScanNetwork führt einen ARP-Scan im konfigurierten Netzwerk aus.
// progressCallback wird aufgerufen, wenn eine IP gescannt wurde.
func (s *Scanner) ScanNetwork(ctx context.Context, progressCallback func()) ([]Host, error) {
	client, err := arp.Dial(s.Interface)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	// Bestimme lokale IP, um diese beim Scan zu überspringen
	addrs, err := s.Interface.Addrs()
	if err != nil {
		return nil, err
	}
	localIPs := make(map[netip.Addr]bool)
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipnet.IP.To4()); ok {
				localIPs[ip] = true
			}
		}
	}

	discovered := make(map[netip.Addr]net.HardwareAddr)
	var mu sync.Mutex

	// mDNS Scan im Hintergrund starten
	iotChan := make(chan map[netip.Addr][]string, 1)
	go func() {
		iotChan <- s.DiscoverIoT(ctx)
	}()

	// Listener Goroutine starten, um ARP-Antworten zu sammeln
	listenCtx, listenCancel := context.WithCancel(ctx)
	defer listenCancel()

	go func() {
		for {
			select {
			case <-listenCtx.Done():
				return
			default:
				_ = client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				pkt, _, err := client.Read()
				if err != nil {
					continue
				}
				if pkt.Operation == arp.OperationReply {
					mu.Lock()
					discovered[pkt.SenderIP] = pkt.SenderHardwareAddr
					mu.Unlock()
				}
			}
		}
	}()

	// Bestimme Start- und End-IP des Subnetzes
	first := s.Target.Masked().Addr()
	last := lastAddr(s.Target)

	// ARP Requests senden
	for addr := first; s.Target.Contains(addr); addr = addr.Next() {
		// Netzwerk- und Broadcast-Adressen überspringen (zählen als Fortschritt)
		if addr == first || addr == last {
			if progressCallback != nil {
				progressCallback()
			}
			if addr == last {
				break
			}
			continue
		}

		// Spezialfälle
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
			if progressCallback != nil {
				progressCallback()
			}
			continue
		}

		// Lokale Interface-IP überspringen (zählt als Fortschritt)
		if localIPs[addr] {
			if progressCallback != nil {
				progressCallback()
			}
			continue
		}

		// ARP Request senden
		_ = client.Request(addr)
		if progressCallback != nil {
			progressCallback()
		}

		// Kurze Pause, um das Netzwerk nicht zu überfluten und UI Zeit zum Atmen zu geben
		time.Sleep(1 * time.Millisecond)

		if addr == last {
			break
		}
	}

	// Kurze Zeit warten, damit letzte Antworten eintreffen können
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(1 * time.Second):
	}

	// Listener stoppen
	listenCancel()

	// Warten auf mDNS Ergebnisse
	iotResults := <-iotChan

	// Für alle gefundenen IPs nun Hostname und Vendor ermitteln
	hosts := make([]Host, 0)
	var wg sync.WaitGroup
	var muHosts sync.Mutex

	mu.Lock()
	for ip, mac := range discovered {
		wg.Add(1)
		go func(targetIP netip.Addr, targetMAC net.HardwareAddr) {
			defer wg.Done()

			hostname := ""
			ctxLookup, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			hostnames, _ := net.DefaultResolver.LookupAddr(ctxLookup, targetIP.String())
			cancel()
			if len(hostnames) > 0 {
				hostname = hostnames[0]
			}

			muHosts.Lock()
			services := iotResults[targetIP]
			deviceType := ""
			for _, srv := range services {
				lowSrv := strings.ToLower(srv)
				if strings.Contains(lowSrv, "_googlecast") || strings.Contains(lowSrv, "_airplay") || strings.Contains(lowSrv, "_spotify") {
					deviceType = "Media/Streaming"
				} else if strings.Contains(lowSrv, "_meshcop") {
					deviceType = "Thread Device"
				} else if strings.Contains(lowSrv, "_matter") {
					deviceType = "Matter Device"
				} else if strings.Contains(lowSrv, "_hap") || strings.Contains(lowSrv, "_hue") {
					deviceType = "Smart Home"
				} else if strings.Contains(lowSrv, "_printer") || strings.Contains(lowSrv, "_ipp") {
					deviceType = "Printer"
				} else if strings.Contains(lowSrv, "_sonos") {
					deviceType = "Sonos Speaker"
				}
			}

			hosts = append(hosts, Host{
				IP:         targetIP,
				MAC:        targetMAC,
				Hostname:   hostname,
				Vendor:     LookupVendor(targetMAC.String()),
				DeviceType: deviceType,
				Services:   services,
			})
			muHosts.Unlock()
		}(ip, mac)
	}
	mu.Unlock()

	wg.Wait()
	return hosts, nil
}

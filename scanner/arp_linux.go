//go:build linux
// +build linux

package scanner

import (
	"context"
	"net"
	"net/netip"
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

	// Bestimme lokale IPs, um diese beim Scan zu überspringen
	localIPs, err := s.localIPv4s()
	if err != nil {
		return nil, err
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
		// Netz- und Broadcast-Adresse zählen nicht als Fortschritt, da sie
		// auch in IPCount() nicht enthalten sind.
		if addr == first || addr == last {
			if addr == last {
				break
			}
			continue
		}

		// Spezialfälle und eigene IPs überspringen, aber als Fortschritt zählen
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || localIPs[addr] {
			if progressCallback != nil {
				progressCallback()
			}
			continue
		}

		_ = client.Request(addr)
		if progressCallback != nil {
			progressCallback()
		}

		// Kurze Pause, um das Netzwerk nicht zu überfluten und der UI Zeit zum Atmen zu geben
		time.Sleep(1 * time.Millisecond)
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

	// Snapshot der gefundenen Hosts ziehen, damit der Listener-State nicht
	// während der Anreicherung gelesen wird
	mu.Lock()
	snapshot := make(map[netip.Addr]net.HardwareAddr, len(discovered))
	for ip, mac := range discovered {
		snapshot[ip] = mac
	}
	mu.Unlock()

	s.addLocalHost(snapshot, localIPs)

	return buildHosts(ctx, snapshot, iotResults, localIPs), nil
}

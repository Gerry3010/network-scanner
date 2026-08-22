package scanner

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// classifyServices leitet aus den via mDNS gefundenen Diensten einen Gerätetyp ab.
func classifyServices(services []string) string {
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
	return deviceType
}

// buildHosts reichert die gefundenen IP/MAC-Paare parallel mit Reverse-DNS-Hostname,
// Hersteller und mDNS-Diensten an. Wird von allen Plattform-Implementierungen genutzt.
func buildHosts(ctx context.Context, discovered map[netip.Addr]net.HardwareAddr, iotResults map[netip.Addr][]string, localIPs map[netip.Addr]bool) []Host {
	hosts := make([]Host, 0, len(discovered))
	var wg sync.WaitGroup
	var mu sync.Mutex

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

			isLocal := localIPs[targetIP]

			// Der eigene Rechner ist per Reverse-DNS oft nicht auflösbar;
			// der lokale Hostname ist dann die bessere Auskunft.
			if isLocal && hostname == "" {
				if name, err := os.Hostname(); err == nil {
					hostname = name
				}
			}

			services := iotResults[targetIP]
			host := Host{
				IP:         targetIP,
				MAC:        targetMAC,
				Hostname:   hostname,
				Vendor:     LookupVendor(targetMAC.String()),
				DeviceType: classifyServices(services),
				Services:   services,
				IsLocal:    isLocal,
			}

			mu.Lock()
			hosts = append(hosts, host)
			mu.Unlock()
		}(ip, mac)
	}

	wg.Wait()

	// Stabile Reihenfolge - ohne das wechselt die Liste bei jedem Scan, weil
	// die Hosts aus einer Map stammen.
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].IP.Less(hosts[j].IP) })

	return dedupeByHostname(hosts)
}

// dedupeByHostname fasst Einträge mit gleichem Hostnamen zusammen. Ein Router
// mit Proxy-ARP beantwortet ARP-Anfragen für mehrere IPs mit seiner eigenen
// MAC - dasselbe Gerät erscheint dann mehrfach in der Liste. Hosts ohne
// Hostnamen bleiben unangetastet, da sie sich nicht zuordnen lassen.
//
// Erwartet eine nach IP sortierte Liste: der erste Treffer gewinnt, damit
// die niedrigste IP als Repräsentant erhalten bleibt.
func dedupeByHostname(hosts []Host) []Host {
	indexByName := make(map[string]int)
	out := make([]Host, 0, len(hosts))

	for _, host := range hosts {
		key := strings.ToLower(strings.TrimSuffix(host.Hostname, "."))
		if key == "" {
			out = append(out, host)
			continue
		}

		idx, seen := indexByName[key]
		if !seen {
			indexByName[key] = len(out)
			out = append(out, host)
			continue
		}

		out[idx] = mergeHost(out[idx], host)
	}

	return out
}

// mergeHost übernimmt in den bestehenden Eintrag, was dort noch fehlt.
func mergeHost(keep, other Host) Host {
	if keep.DeviceType == "" {
		keep.DeviceType = other.DeviceType
	}
	if keep.Vendor == "Unknown Vendor" && other.Vendor != "" {
		keep.Vendor = other.Vendor
	}
	keep.IsLocal = keep.IsLocal || other.IsLocal
	keep.Services = mergeServices(keep.Services, other.Services)
	return keep
}

// mergeServices vereinigt zwei Dienstlisten ohne Duplikate.
func mergeServices(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))

	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}

	if len(out) == 0 {
		return nil
	}
	return out
}

// addLocalHost ergänzt den eigenen Rechner. Er beantwortet die eigenen
// ARP-Anfragen nicht und fehlt daher in der Discovery, gehört aber in die
// Übersicht.
func (s *Scanner) addLocalHost(discovered map[netip.Addr]net.HardwareAddr, localIPs map[netip.Addr]bool) {
	mac := s.Interface.HardwareAddr
	if len(mac) == 0 {
		return
	}

	for ip := range localIPs {
		if s.Target.Contains(ip) {
			discovered[ip] = mac
		}
	}
}

// localIPv4s liefert die eigenen IPv4-Adressen des Interfaces.
func (s *Scanner) localIPv4s() (map[netip.Addr]bool, error) {
	addrs, err := s.Interface.Addrs()
	if err != nil {
		return nil, err
	}

	localIPs := make(map[netip.Addr]bool)
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		if v4 := ipnet.IP.To4(); v4 != nil {
			if ip, ok := netip.AddrFromSlice(v4); ok {
				localIPs[ip] = true
			}
		}
	}
	return localIPs, nil
}

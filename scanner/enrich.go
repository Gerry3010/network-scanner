package scanner

import (
	"context"
	"net"
	"net/netip"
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
func buildHosts(ctx context.Context, discovered map[netip.Addr]net.HardwareAddr, iotResults map[netip.Addr][]string) []Host {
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

			services := iotResults[targetIP]
			host := Host{
				IP:         targetIP,
				MAC:        targetMAC,
				Hostname:   hostname,
				Vendor:     LookupVendor(targetMAC.String()),
				DeviceType: classifyServices(services),
				Services:   services,
			}

			mu.Lock()
			hosts = append(hosts, host)
			mu.Unlock()
		}(ip, mac)
	}

	wg.Wait()
	return hosts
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

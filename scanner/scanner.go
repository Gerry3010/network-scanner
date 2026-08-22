// Package scanner enthält die Logik für Netzwerk-Scans, Port-Scans und mDNS-Discovery.
package scanner

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/grandcat/zeroconf"
)

// Host repräsentiert ein im Netzwerk gefundenes Gerät.
type Host struct {
	IP         netip.Addr       // IP-Adresse des Hosts
	MAC        net.HardwareAddr // MAC-Adresse des Hosts
	Hostname   string           // Hostname (falls auflösbar)
	Vendor     string           // Hersteller der Hardware
	DeviceType string           // Kategorisierter Gerätetyp (z.B. "Smart Home")
	Services   []string         // Liste der via mDNS gefundenen Dienste
	Ports      []Port           // Liste der gefundenen offenen Ports
}

// Port repräsentiert einen Netzwerk-Port und seinen Status.
type Port struct {
	Number  int    // Portnummer
	Status  string // Status (z.B. "open")
	Service string // Dienstname (optional)
}

// Scanner strukturiert den Netzwerk-Scan
type Scanner struct {
	Interface *net.Interface
	Target    netip.Prefix
}

// NewScanner erstellt einen neuen Scanner für das angegebene Interface.
// Wenn target empty ist, wird das Subnetz des Interfaces automatisch erkannt.
func NewScanner(ifaceName string, target string) (*Scanner, error) {
	var (
		iface *net.Interface
		err   error
	)

	if ifaceName == "" {
		iface, err = defaultInterface()
	} else {
		iface, err = net.InterfaceByName(ifaceName)
	}
	if err != nil {
		return nil, err
	}

	var prefix netip.Prefix
	if target != "" {
		prefix, err = netip.ParsePrefix(target)
		if err != nil {
			return nil, fmt.Errorf("ungültiges Target-Netzwerk: %v", err)
		}
	} else {
		// Automatische Erkennung des Subnetzes
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				if ipnet.IP.To4() != nil {
					// Konvertiere net.IPNet zu netip.Prefix
					addr, _ := netip.AddrFromSlice(ipnet.IP.To4())
					ones, _ := ipnet.Mask.Size()
					prefix = netip.PrefixFrom(addr, ones).Masked()
					break
				}
			}
		}
	}

	if !prefix.IsValid() {
		return nil, fmt.Errorf("konnte kein passendes Netzwerk für Interface %s finden", iface.Name)
	}

	return &Scanner{
		Interface: iface,
		Target:    prefix,
	}, nil
}

// defaultInterface wählt das erste aktive, nicht-Loopback-Interface mit einer
// IPv4-Adresse. Das erspart plattformabhängige Defaults wie eth0 bzw. en0.
func defaultInterface() (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	for i := range ifaces {
		iface := ifaces[i]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := ipnet.IP.To4(); v4 != nil && !ipnet.IP.IsLinkLocalUnicast() {
				return &iface, nil
			}
		}
	}

	return nil, fmt.Errorf("kein aktives Netzwerkinterface mit IPv4-Adresse gefunden")
}

// ScanPorts scannt gängige Ports eines Hosts
func (s *Scanner) ScanPorts(ctx context.Context, ip string) []Port {
	// Gängige Ports + IoT/Home Automation Ports
	commonPorts := []int{
		21, 22, 23, 25, 53, 80, 110, 143, 443, 445, // Standard
		554,                    // RTSP (Kameras)
		1900,                   // SSDP
		3306, 3389, 5432, 8080, // Datenbanken/Remote/Dev
		5000,       // Sonos
		5683,       // CoAP (Zigbee/Matter/IoT)
		8008, 8009, // Google Cast
		51827, // Homebridge
	}
	var ports []Port
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, port := range commonPorts {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			address := fmt.Sprintf("%s:%d", ip, p)
			d := net.Dialer{Timeout: 500 * time.Millisecond}
			conn, err := d.DialContext(ctx, "tcp", address)
			if err == nil {
				conn.Close()
				mu.Lock()
				ports = append(ports, Port{Number: p, Status: "open"})
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()
	return ports
}

// DiscoverIoT nutzt mDNS, um Home-Automation-Geräte und andere Dienste zu finden
func (s *Scanner) DiscoverIoT(ctx context.Context) map[netip.Addr][]string {
	results := make(map[netip.Addr][]string)
	var mu sync.Mutex

	resolver, err := zeroconf.NewResolver(nil)
	if err != nil {
		return results
	}

	// Liste der zu suchenden Services
	serviceTypes := []string{
		"_googlecast._tcp",
		"_hap._tcp",
		"_sonos._tcp",
		"_spotify-connect._tcp",
		"_airplay._tcp",
		"_meshcop._udp", // Thread Border Router
		"_matter._tcp",
		"_matterc._udp",
		"_hue._tcp",
		"_printer._tcp",
		"_ipp._tcp",
	}

	var wg sync.WaitGroup
	for _, serviceType := range serviceTypes {
		wg.Add(1)
		go func(st string) {
			defer wg.Done()
			entries := make(chan *zeroconf.ServiceEntry)

			// Wir scannen für kurze Zeit parallel zum ARP-Scan
			subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()

			err := resolver.Browse(subCtx, st, "local.", entries)
			if err != nil {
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

func lastAddr(p netip.Prefix) netip.Addr {
	if !p.IsValid() {
		return netip.Addr{}
	}
	addr := p.Addr().As4()
	ones := p.Bits()
	mask := ^uint32(0) >> ones

	// Konvertiere bytes zu uint32
	ip := uint32(addr[0])<<24 | uint32(addr[1])<<16 | uint32(addr[2])<<8 | uint32(addr[3])
	lastIP := ip | mask

	return netip.AddrFrom4([4]byte{
		byte(lastIP >> 24),
		byte(lastIP >> 16),
		byte(lastIP >> 8),
		byte(lastIP),
	})
}

// IPCount berechnet die Anzahl der nutzbaren IPs im Zielnetzwerk (ohne Net/Broadcast)
func (s *Scanner) IPCount() int {
	ones := s.Target.Bits()
	if s.Target.Addr().Is4() {
		count := 1 << (32 - ones)
		if count > 2 {
			return count - 2 // Abzüglich Netz- und Broadcast-Adresse
		}
		return count
	}
	return 0
}

//go:embed vendors.json
var vendorsJSON []byte

var (
	vendorsMap  map[string]string
	vendorsOnce sync.Once
)

// LookupVendor ist ein hersteller-lookup basierend auf der MAC-adresse
func LookupVendor(mac string) string {
	vendorsOnce.Do(func() {
		vendorsMap = make(map[string]string)
		if err := json.Unmarshal(vendorsJSON, &vendorsMap); err != nil {
			vendorsMap = make(map[string]string)
		}
	})

	if len(mac) < 8 {
		return "Unknown Vendor"
	}

	// Normalisiere MAC zu OUI Format im JSON (XX-XX-XX)
	prefix := strings.ToUpper(mac[:8])
	prefix = strings.ReplaceAll(prefix, ":", "-")

	if vendor, ok := vendorsMap[prefix]; ok {
		return vendor
	}

	return "Unknown Vendor"
}

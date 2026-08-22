// Package scanner enthält die Logik für Netzwerk-Scans, Port-Scans und mDNS-Discovery.
package scanner

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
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
	IsLocal    bool             // true, wenn dies der Rechner ist, auf dem der Scan läuft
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
	Ports     []int // zu scannende Ports; leer bedeutet defaultPorts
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
		Ports:     append([]int(nil), defaultPorts...),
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

// serviceTypes sind die mDNS-Dienste, nach denen gesucht wird.
// Die eigentliche Suche ist plattformabhaengig: siehe mdns_darwin.go und
// mdns_other.go.
var serviceTypes = []string{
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

// portScanWorkers begrenzt die parallelen Verbindungsversuche. Ohne Grenze
// wuerde eine grosse konfigurierte Portliste ebenso viele Goroutinen und
// Sockets auf einmal oeffnen.
const portScanWorkers = 128

// PortList liefert die konfigurierten Ports, ersatzweise die Standardliste.
func (s *Scanner) PortList() []int {
	if len(s.Ports) > 0 {
		return s.Ports
	}
	return defaultPorts
}

// ScanPorts scannt die konfigurierten Ports eines Hosts.
// Das Ergebnis ist aufsteigend nach Portnummer sortiert.
func (s *Scanner) ScanPorts(ctx context.Context, ip string) []Port {
	var ports []Port
	var wg sync.WaitGroup
	var mu sync.Mutex

	sem := make(chan struct{}, portScanWorkers)

	for _, port := range s.PortList() {
		select {
		case <-ctx.Done():
			wg.Wait()
			sortPorts(ports)
			return ports
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()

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

	// Die Ports werden nebenlaeufig gefunden und landen daher in zufaelliger
	// Reihenfolge in der Liste.
	sortPorts(ports)
	return ports
}

func sortPorts(ports []Port) {
	sort.Slice(ports, func(i, j int) bool { return ports[i].Number < ports[j].Number })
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

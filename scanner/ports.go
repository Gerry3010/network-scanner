package scanner

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// defaultPorts werden gescannt, solange nichts anderes konfiguriert ist:
// gängige Dienste plus IoT-/Home-Automation-Ports.
var defaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 143, 443, 445, // Standard
	554,                    // RTSP (Kameras)
	1900,                   // SSDP
	3306, 3389, 5432, 8080, // Datenbanken/Remote/Dev
	5000,       // Sonos
	5683,       // CoAP (Zigbee/Matter/IoT)
	8008, 8009, // Google Cast
	51827, // Homebridge
}

const (
	minPort = 1
	maxPort = 65535

	// maxPortCount begrenzt, wie viele Ports eine Konfiguration umfassen darf.
	// Der Portscan laeuft mit begrenzter Parallelitaet; ohne Obergrenze wuerde
	// etwa "1-65535" die Oberflaeche minutenlang blockieren.
	maxPortCount = 4096
)

// ParsePortList liest eine Portangabe wie "22,80,443" oder "8000-8010,22".
// Trenner sind Komma und Leerzeichen, Bereiche werden mit "-" geschrieben.
// Das Ergebnis ist aufsteigend sortiert und frei von Duplikaten.
func ParsePortList(input string) ([]int, error) {
	fields := strings.FieldsFunc(input, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})

	seen := make(map[int]bool)
	ports := make([]int, 0, len(fields))

	for _, field := range fields {
		low, high, err := parsePortRange(field)
		if err != nil {
			return nil, err
		}

		for p := low; p <= high; p++ {
			if seen[p] {
				continue
			}
			seen[p] = true
			ports = append(ports, p)

			if len(ports) > maxPortCount {
				return nil, fmt.Errorf("zu viele Ports (Maximum %d)", maxPortCount)
			}
		}
	}

	if len(ports) == 0 {
		return nil, fmt.Errorf("keine Ports angegeben")
	}

	sort.Ints(ports)
	return ports, nil
}

// parsePortRange liest einen einzelnen Eintrag - "80" oder "8000-8010".
func parsePortRange(field string) (int, int, error) {
	if lowStr, highStr, isRange := strings.Cut(field, "-"); isRange {
		low, err := parsePort(lowStr)
		if err != nil {
			return 0, 0, err
		}
		high, err := parsePort(highStr)
		if err != nil {
			return 0, 0, err
		}
		if low > high {
			return 0, 0, fmt.Errorf("ungültiger Bereich %q: %d liegt über %d", field, low, high)
		}
		return low, high, nil
	}

	port, err := parsePort(field)
	if err != nil {
		return 0, 0, err
	}
	return port, port, nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	port, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q ist keine Portnummer", s)
	}
	if port < minPort || port > maxPort {
		return 0, fmt.Errorf("Port %d liegt außerhalb von %d-%d", port, minPort, maxPort)
	}
	return port, nil
}

// FormatPortList schreibt eine Portliste kompakt, zusammenhaengende Bereiche
// zusammengefasst: [21 22 23 25] wird zu "21-23,25". Gegenstueck zu
// ParsePortList, damit die aktuelle Auswahl wieder editierbar angezeigt
// werden kann.
func FormatPortList(ports []int) string {
	if len(ports) == 0 {
		return ""
	}

	sorted := append([]int(nil), ports...)
	sort.Ints(sorted)

	var parts []string
	start := sorted[0]
	prev := sorted[0]

	flush := func() {
		switch {
		case start == prev:
			parts = append(parts, strconv.Itoa(start))
		case prev == start+1:
			parts = append(parts, strconv.Itoa(start), strconv.Itoa(prev))
		default:
			parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
		}
	}

	for _, p := range sorted[1:] {
		if p == prev || p == prev+1 {
			prev = p
			continue
		}
		flush()
		start, prev = p, p
	}
	flush()

	return strings.Join(parts, ",")
}

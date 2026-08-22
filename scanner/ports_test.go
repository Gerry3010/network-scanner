package scanner

import (
	"reflect"
	"sort"
	"testing"
)

func TestParsePortList(t *testing.T) {
	valid := []struct {
		name  string
		input string
		want  []int
	}{
		{"einzelner Port", "80", []int{80}},
		{"Liste", "22,80,443", []int{22, 80, 443}},
		{"Leerzeichen als Trenner", "22 80 443", []int{22, 80, 443}},
		{"gemischte Trenner", "22, 80,  443", []int{22, 80, 443}},
		{"Bereich", "8000-8003", []int{8000, 8001, 8002, 8003}},
		{"Bereich und Einzelport", "22,8000-8002", []int{22, 8000, 8001, 8002}},
		{"wird sortiert", "443,22,80", []int{22, 80, 443}},
		{"Duplikate entfallen", "80,80,80", []int{80}},
		{"überlappender Bereich", "80-82,81-83", []int{80, 81, 82, 83}},
		{"Randwerte", "1,65535", []int{1, 65535}},
		{"Bereich mit gleichem Anfang und Ende", "80-80", []int{80}},
	}

	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePortList(tc.input)
			if err != nil {
				t.Fatalf("unerwarteter Fehler: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ParsePortList(%q) = %v, erwartet %v", tc.input, got, tc.want)
			}
		})
	}

	invalid := []struct {
		name  string
		input string
	}{
		{"leer", ""},
		{"nur Trenner", " , , "},
		{"keine Zahl", "http"},
		{"Port 0", "0"},
		{"zu groß", "65536"},
		{"negativer Bereich", "100-50"},
		{"unvollständiger Bereich", "80-"},
		{"zu viele Ports", "1-65535"},
	}

	for _, tc := range invalid {
		t.Run("Fehler: "+tc.name, func(t *testing.T) {
			if got, err := ParsePortList(tc.input); err == nil {
				t.Errorf("ParsePortList(%q) = %v, erwartete einen Fehler", tc.input, got)
			}
		})
	}
}

func TestFormatPortList(t *testing.T) {
	tests := []struct {
		name  string
		ports []int
		want  string
	}{
		{"leer", nil, ""},
		{"einzeln", []int{80}, "80"},
		{"unzusammenhängend", []int{22, 80, 443}, "22,80,443"},
		{"Bereich ab drei", []int{21, 22, 23}, "21-23"},
		{"zwei Aufeinanderfolgende bleiben einzeln", []int{8008, 8009}, "8008,8009"},
		{"gemischt", []int{21, 22, 23, 25, 80}, "21-23,25,80"},
		{"unsortierte Eingabe", []int{443, 22, 80}, "22,80,443"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := FormatPortList(tc.ports); got != tc.want {
				t.Errorf("FormatPortList(%v) = %q, erwartet %q", tc.ports, got, tc.want)
			}
		})
	}
}

// TestFormatParseRoundtrip stellt sicher, dass die Anzeige im Konfigurations-
// dialog wieder einlesbar ist.
func TestFormatParseRoundtrip(t *testing.T) {
	original := append([]int(nil), defaultPorts...)
	sort.Ints(original)

	formatted := FormatPortList(defaultPorts)
	parsed, err := ParsePortList(formatted)
	if err != nil {
		t.Fatalf("%q liess sich nicht zurücklesen: %v", formatted, err)
	}
	if !reflect.DeepEqual(parsed, original) {
		t.Errorf("Roundtrip über %q ergab %v, erwartet %v", formatted, parsed, original)
	}
}

func TestSortPorts(t *testing.T) {
	ports := []Port{{Number: 443}, {Number: 22}, {Number: 8080}, {Number: 80}}
	sortPorts(ports)

	want := []int{22, 80, 443, 8080}
	for i, p := range ports {
		if p.Number != want[i] {
			t.Fatalf("Reihenfolge = %v, erwartet %v", ports, want)
		}
	}
}

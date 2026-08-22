//go:build darwin
// +build darwin

package scanner

import "testing"

func TestNormalizeMAC(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
		ok   bool
	}{
		{"macOS-Kurzform ohne führende Null", "8:b6:57:6f:36:a6", "08:b6:57:6f:36:a6", true},
		{"mehrere verkürzte Oktette", "42:39:b:7c:64:7f", "42:39:0b:7c:64:7f", true},
		{"bereits vollständig", "c8:69:cd:0b:83:37", "c8:69:cd:0b:83:37", true},
		{"Großschreibung wird normalisiert", "C8:69:CD:0B:83:37", "c8:69:cd:0b:83:37", true},
		{"unvollständiger Eintrag", "(incomplete)", "", false},
		{"Broadcast wird verworfen", "ff:ff:ff:ff:ff:ff", "", false},
		{"Nulladresse wird verworfen", "0:0:0:0:0:0", "", false},
		{"zu wenige Oktette", "8:b6:57", "", false},
		{"zu langes Oktett", "8:b6:57:6f:36:a6b", "", false},
		{"leeres Oktett", "8::57:6f:36:a6", "", false},
		{"kein Hex", "zz:b6:57:6f:36:a6", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mac, ok := normalizeMAC(tt.raw)
			if ok != tt.ok {
				t.Fatalf("normalizeMAC(%q) ok = %v, erwartet %v", tt.raw, ok, tt.ok)
			}
			if ok && mac.String() != tt.want {
				t.Errorf("normalizeMAC(%q) = %q, erwartet %q", tt.raw, mac.String(), tt.want)
			}
		})
	}
}

// TestNormalizeMACFeedsVendorLookup sichert die eigentliche Fehlerquelle ab:
// LookupVendor schneidet mac[:8] ab, eine unnormalisierte macOS-MAC würde
// damit den falschen OUI-Prefix bilden.
func TestNormalizeMACFeedsVendorLookup(t *testing.T) {
	mac, ok := normalizeMAC("8:b6:57:6f:36:a6")
	if !ok {
		t.Fatal("normalizeMAC schlug fehl")
	}
	if got, want := mac.String()[:8], "08:b6:57"; got != want {
		t.Errorf("OUI-Prefix = %q, erwartet %q", got, want)
	}
}

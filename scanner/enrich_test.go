package scanner

import (
	"net/netip"
	"reflect"
	"testing"
)

func host(ip, hostname, deviceType string, services ...string) Host {
	return Host{
		IP:         netip.MustParseAddr(ip),
		Hostname:   hostname,
		DeviceType: deviceType,
		Services:   services,
	}
}

func TestDedupeByHostname(t *testing.T) {
	t.Run("gleicher Hostname wird zusammengefasst", func(t *testing.T) {
		in := []Host{
			host("10.0.0.38", "printpi.fritz.box.", "Printer", "_printer._tcp"),
			host("10.0.0.46", "printpi.fritz.box.", "Printer", "_ipp._tcp"),
		}
		out := dedupeByHostname(in)

		if len(out) != 1 {
			t.Fatalf("erwartet 1 Eintrag, bekam %d", len(out))
		}
		if got := out[0].IP.String(); got != "10.0.0.38" {
			t.Errorf("niedrigste IP sollte gewinnen, bekam %s", got)
		}
		want := []string{"_printer._tcp", "_ipp._tcp"}
		if !reflect.DeepEqual(out[0].Services, want) {
			t.Errorf("Dienste = %v, erwartet %v", out[0].Services, want)
		}
	})

	t.Run("Hostname ohne Punkt und Groß/Klein egal", func(t *testing.T) {
		in := []Host{
			host("10.0.0.1", "Fritz.Box", ""),
			host("10.0.0.2", "fritz.box.", ""),
		}
		if out := dedupeByHostname(in); len(out) != 1 {
			t.Errorf("erwartet 1 Eintrag, bekam %d", len(out))
		}
	})

	t.Run("leere Hostnamen bleiben getrennt", func(t *testing.T) {
		in := []Host{
			host("10.0.0.20", "", ""),
			host("10.0.0.43", "", ""),
			host("10.0.0.45", "", ""),
		}
		if out := dedupeByHostname(in); len(out) != 3 {
			t.Errorf("erwartet 3 Einträge, bekam %d", len(out))
		}
	})

	t.Run("verschiedene Hostnamen bleiben getrennt", func(t *testing.T) {
		in := []Host{
			host("10.0.0.1", "fritz.box.", ""),
			host("10.0.0.22", "wohnzimmer-2.fritz.box.", "Media/Streaming"),
		}
		if out := dedupeByHostname(in); len(out) != 2 {
			t.Errorf("erwartet 2 Einträge, bekam %d", len(out))
		}
	})

	t.Run("fehlende Angaben werden ergaenzt", func(t *testing.T) {
		a := host("10.0.0.38", "printpi.fritz.box.", "")
		a.Vendor = "Unknown Vendor"
		b := host("10.0.0.46", "printpi.fritz.box.", "Printer")
		b.Vendor = "Canon"
		b.IsLocal = true

		out := dedupeByHostname([]Host{a, b})
		if len(out) != 1 {
			t.Fatalf("erwartet 1 Eintrag, bekam %d", len(out))
		}
		if out[0].DeviceType != "Printer" {
			t.Errorf("DeviceType = %q, erwartet Printer", out[0].DeviceType)
		}
		if out[0].Vendor != "Canon" {
			t.Errorf("Vendor = %q, erwartet Canon", out[0].Vendor)
		}
		if !out[0].IsLocal {
			t.Error("IsLocal sollte übernommen werden")
		}
	})

	t.Run("Dienste werden nicht doppelt geführt", func(t *testing.T) {
		in := []Host{
			host("10.0.0.38", "printpi.", "", "_ipp._tcp"),
			host("10.0.0.46", "printpi.", "", "_ipp._tcp"),
		}
		out := dedupeByHostname(in)
		if len(out[0].Services) != 1 {
			t.Errorf("Dienste = %v, erwartet genau einen", out[0].Services)
		}
	})
}

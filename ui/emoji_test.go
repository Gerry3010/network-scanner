package ui

import (
	"strings"
	"testing"

	"network-scanner/scanner"

	"github.com/mattn/go-runewidth"
)

// TestDeviceEmojiWidth stellt sicher, dass jedes Symbol genau zwei Spalten
// breit ist und ohne Variation Selector auskommt. Zeichen mit U+FE0F werden
// von Terminal.app als eine Spalte gerechnet, aber zwei Spalten breit
// gezeichnet - der Glyph überdeckt dann das trennende Leerzeichen.
func TestDeviceEmojiWidth(t *testing.T) {
	cases := []struct {
		name string
		host scanner.Host
	}{
		{"ohne Typ", scanner.Host{}},
		{"eigenes Gerät", scanner.Host{IsLocal: true}},
		{"Thread Device", scanner.Host{DeviceType: "Thread Device"}},
		{"Matter Device", scanner.Host{DeviceType: "Matter Device"}},
		{"Smart Home", scanner.Host{DeviceType: "Smart Home"}},
		{"Media/Streaming", scanner.Host{DeviceType: "Media/Streaming"}},
		{"Printer", scanner.Host{DeviceType: "Printer"}},
		{"Sonos Speaker", scanner.Host{DeviceType: "Sonos Speaker"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			emoji := deviceEmoji(tc.host)

			if strings.ContainsRune(emoji, '️') {
				t.Errorf("%q enthält einen Variation Selector (U+FE0F)", emoji)
			}
			if w := runewidth.StringWidth(emoji); w != 2 {
				t.Errorf("%q ist %d Spalten breit, erwartet 2", emoji, w)
			}
		})
	}
}

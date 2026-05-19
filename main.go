// Package main ist der Einstiegspunkt für den Netzwerkscanner.
package main

import (
	"flag"
	"fmt"
	"log"
	"network-scanner/ui"
	"os"
)

func main() {
	// Kommandozeilenparameter definieren
	iface := flag.String("i", "eth0", "Netzwerkinterface für den Scan (z.B. eth0, wlan0)")
	target := flag.String("t", "", "Ziel-Netzwerk im CIDR Format (z.B. 192.168.1.0/24). Falls leer, wird das Subnetz des Interfaces verwendet.")
	flag.Parse()

	// Prüfung auf Root-Rechte
	if os.Geteuid() != 0 {
		fmt.Println("⚠️  Warnung: ARP-Scanning erfordert Root-Rechte (sudo).")
	}

	// TUI Anwendung starten
	err := ui.StartApp(*iface, *target)
	if err != nil {
		log.Fatalf("❌ Fehler beim Starten der Anwendung: %v", err)
	}
}

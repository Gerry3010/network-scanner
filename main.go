// Package main ist der Einstiegspunkt für den Netzwerkscanner.
package main

import (
	"flag"
	"fmt"
	"log"
	"network-scanner/ui"
	"os"
	"runtime"
)

func main() {
	// Kommandozeilenparameter definieren
	iface := flag.String("i", "", "Netzwerkinterface für den Scan (z.B. eth0, en0). Falls leer, wird das aktive Interface automatisch erkannt.")
	target := flag.String("t", "", "Ziel-Netzwerk im CIDR Format (z.B. 192.168.1.0/24). Falls leer, wird das Subnetz des Interfaces verwendet.")
	flag.Parse()

	// Prüfung auf Root-Rechte. Nur der Linux-Pfad nutzt Raw Sockets; unter macOS
	// wird der ARP-Cache über normale UDP-Probes befüllt und braucht kein sudo.
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		fmt.Println("⚠️  Warnung: ARP-Scanning erfordert unter Linux Root-Rechte (sudo).")
	}

	// TUI Anwendung starten
	err := ui.StartApp(*iface, *target)
	if err != nil {
		log.Fatalf("❌ Fehler beim Starten der Anwendung: %v", err)
	}
}

# Go Network Scanner TUI 🔍

Ein leistungsstarker, interaktiver Netzwerkscanner in Go mit einer modernen Bubble-Tea-Oberfläche. Dieses Tool kombiniert ARP-Scanning, mDNS-Discovery (für IoT-Geräte) und Portscanning in einer übersichtlichen Terminal-Anwendung.

## Features

- **ARP-Scan**: Schnelle Identifizierung aller Geräte im lokalen Netzwerk.
- **Hersteller-Erkennung**: Automatische Identifizierung des Hardware-Herstellers basierend auf einer integrierten Datenbank mit über 39.000 Einträgen.
- **IoT/Smart-Home Discovery**: Erkennt Matter, Thread, HomeKit, Sonos und andere Dienste via mDNS.
- **Integrierter Portscanner**: Scannt gängige und IoT-spezifische Ports für ausgewählte Geräte.
- **Interaktive TUI**: Moderne Split-View-Oberfläche mit Emojis und Fortschrittsanzeige.
- **Flexibel**: Konfigurierbare IP-Ranges (CIDR) und Filterung nach Herstellern.
- **Plattformübergreifend**: Unterstützt Linux (empfohlen), macOS und Windows (eingeschränkt bei ARP).

## Installation

### Voraussetzungen
- Go 1.26 oder höher
- Root-Rechte (für ARP-Scanning)

### Build
```bash
go build -o network-scanner
```

## Nutzung

Starten Sie den Scanner mit Root-Rechten:

```bash
sudo ./network-scanner -i <interface>
```

Beispiel:
```bash
sudo ./network-scanner -i eth0
```

### Tastenkürzel
- `s`: Netzwerk-Scan starten
- `Enter`: Portscan für das ausgewählte Gerät ausführen
- `f`: Liste nach Hersteller filtern
- `t`: IP-Range (Subnetz) konfigurieren
- `q` / `Strg+C`: Anwendung beenden

## Screenshots
*(Platzhalter für Screenshots)*

## Technische Details

- **Sprache**: Go (Golang)
- **TUI Framework**: [Bubble Tea](https://github.com/charmbracelet/bubbletea)
- **Styling**: [Lip Gloss](https://github.com/charmbracelet/lipgloss)
- **Netzwerk**: 
  - `mdlayher/arp` für ARP-Pakete
  - `grandcat/zeroconf` für mDNS Discovery

## Release-Pipeline

Dieses Projekt nutzt GitHub Actions, um bei jedem neuen Git-Tag automatisch Binärdateien für verschiedene Betriebssysteme (Linux, Windows, macOS) zu erstellen und als GitHub Release zu veröffentlichen.

## Lizenz
MIT License

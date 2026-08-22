# Go Network Scanner TUI 🔍

Ein leistungsstarker, interaktiver Netzwerkscanner in Go mit einer modernen Bubble-Tea-Oberfläche. Dieses Tool kombiniert ARP-Scanning, mDNS-Discovery (für IoT-Geräte) und Portscanning in einer übersichtlichen Terminal-Anwendung.

## Features

- **ARP-Scan**: Schnelle Identifizierung aller Geräte im lokalen Netzwerk.
- **Hersteller-Erkennung**: Automatische Identifizierung des Hardware-Herstellers basierend auf einer integrierten Datenbank mit über 39.000 Einträgen.
- **IoT/Smart-Home Discovery**: Erkennt Matter, Thread, HomeKit, Sonos und andere Dienste via mDNS.
- **Integrierter Portscanner**: Scannt gängige und IoT-spezifische Ports für ausgewählte Geräte; die Portliste ist zur Laufzeit konfigurierbar.
- **Interaktive TUI**: Moderne Split-View-Oberfläche mit Emojis und Fortschrittsanzeige.
- **Flexibel**: Konfigurierbare IP-Ranges (CIDR) und Filterung nach Herstellern.
- **Plattformübergreifend**: Vollständige Geräte-Discovery unter Linux und macOS; unter Windows steht nur der Portscanner zur Verfügung.
- **macOS-App**: Doppelklickbares Bundle, das den Scanner in einem halbtransparenten Terminal-Fenster mit Blur startet.

## Installation

### Voraussetzungen
- Go 1.26 oder höher
- Linux: Root-Rechte (ARP-Scanning nutzt dort Raw Sockets)
- macOS: keine Sonderrechte nötig

### Build
```bash
go build -o network-scanner
```

### macOS-App bauen
```bash
./packaging/build-app.sh
```
Erzeugt `dist/Network Scanner.app` — doppelklickbar, öffnet ein eigenes
Terminal-Fenster mit halbtransparentem, unscharf hinterlegtem Profil.
Zum Installieren einfach nach `/Applications` ziehen.

## Nutzung

**Linux** (Root erforderlich):
```bash
sudo ./network-scanner -i eth0
```

**macOS** (ohne sudo):
```bash
./network-scanner -i en0
```

Ohne `-i` wird das erste aktive Interface mit IPv4-Adresse automatisch gewählt.

### Tastenkürzel
- `s`: Netzwerk-Scan starten
- `Enter`: Portscan für das ausgewählte Gerät ausführen
- `f`: Liste nach Hersteller filtern
- `t`: IP-Range (Subnetz) konfigurieren
- `p`: Zu scannende Ports konfigurieren (z.B. `22,80,443` oder `8000-8010`)
- `q` / `Strg+C`: Anwendung beenden

## Screenshots
*(Platzhalter für Screenshots)*

## Technische Details

- **Sprache**: Go (Golang)
- **TUI Framework**: [Bubble Tea](https://github.com/charmbracelet/bubbletea)
- **Styling**: [Lip Gloss](https://github.com/charmbracelet/lipgloss)
- **Netzwerk**:
  - Linux: `mdlayher/arp` für ARP-Pakete über Raw Sockets (AF_PACKET)
  - macOS: UDP-Probes füllen den Kernel-ARP-Cache, der anschließend ausgelesen
    wird — dieser Weg kommt ohne Root-Rechte aus, weil AF_PACKET dort nicht
    existiert
  - `grandcat/zeroconf` für mDNS Discovery

## Release-Pipeline

Dieses Projekt nutzt GitHub Actions, um bei jedem neuen Git-Tag automatisch Binärdateien für verschiedene Betriebssysteme (Linux, Windows, macOS) zu erstellen und als GitHub Release zu veröffentlichen.

## Lizenz
MIT License

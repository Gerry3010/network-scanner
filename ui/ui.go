// Package ui implementiert das interaktive Terminal-Benutzerinterface (TUI).
package ui

import (
	"context"
	"fmt"
	"network-scanner/scanner"
	"strings"

	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/progress"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

func init() {
	// Verbessert die Breitenberechnung von Emojis in modernen Terminals
	runewidth.DefaultCondition.EastAsianWidth = true
}

var (
	titleStyle        = lipgloss.NewStyle().MarginLeft(2)
	itemStyle         = lipgloss.NewStyle().PaddingLeft(4)
	selectedItemStyle = lipgloss.NewStyle().PaddingLeft(2).Foreground(lipgloss.Color("170"))
	docStyle          = lipgloss.NewStyle().Margin(1, 1)
	helpStyle         = lipgloss.NewStyle().Foreground(lipgloss.Color("241")).Margin(1, 2)
	leftColumnStyle   = lipgloss.NewStyle().Padding(0, 1)
	detailStyle       = lipgloss.NewStyle().Padding(0, 2)
)

type keyMap struct {
	Scan       key.Binding
	PortScan   key.Binding
	Filter     key.Binding
	Config     key.Binding
	PortConfig key.Binding
	Quit       key.Binding
}

func (k keyMap) ShortHelp() []key.Binding {
	return []key.Binding{k.Scan, k.PortScan, k.Filter, k.Config, k.PortConfig, k.Quit}
}

func (k keyMap) FullHelp() [][]key.Binding {
	return [][]key.Binding{
		{k.Scan, k.PortScan, k.Filter, k.Config, k.PortConfig, k.Quit},
	}
}

var keys = keyMap{
	Scan: key.NewBinding(
		key.WithKeys("s"),
		key.WithHelp("s", "scan network"),
	),
	PortScan: key.NewBinding(
		key.WithKeys("enter"),
		key.WithHelp("enter", "port scan"),
	),
	Filter: key.NewBinding(
		key.WithKeys("f"),
		key.WithHelp("f", "filter vendor"),
	),
	Config: key.NewBinding(
		key.WithKeys("t"),
		key.WithHelp("t", "config ip range"),
	),
	PortConfig: key.NewBinding(
		key.WithKeys("p"),
		key.WithHelp("p", "config ports"),
	),
	Quit: key.NewBinding(
		key.WithKeys("q", "ctrl+c"),
		key.WithHelp("q", "quit"),
	),
}

type item struct {
	host scanner.Host
}

// deviceEmoji waehlt das Symbol fuer einen Host. Der eigene Rechner bekommt
// ein eigenes, damit er in der Liste sofort ins Auge faellt.
//
// Nur Symbole verwenden, die von sich aus in Emoji-Darstellung erscheinen
// (Emoji_Presentation=Yes). Zeichen, die dafuer einen Variation Selector
// (U+FE0F) brauchen, zerlegen die Ausrichtung: Terminal.app rechnet sie eine
// Spalte breit, zeichnet den Glyph aber zwei Spalten breit - er ueberdeckt
// dann das folgende Leerzeichen. TestDeviceEmojiWidth haelt das fest.
func deviceEmoji(h scanner.Host) string {
	if h.IsLocal {
		return "⭐"
	}

	switch h.DeviceType {
	case "Thread Device":
		return "🧵"
	case "Matter Device":
		return "🧩"
	case "Smart Home":
		return "🏠"
	case "Media/Streaming":
		return "📺"
	case "Printer":
		return "📠"
	case "Sonos Speaker":
		return "🔊"
	}
	return "💻"
}

func (i item) Title() string {
	emoji := deviceEmoji(i.host)

	// Wir nutzen ein einfaches Padding. lipgloss.Width wird später zur Ausrichtung verwendet.
	title := fmt.Sprintf("%s %s ", emoji, i.host.IP.String())
	switch {
	case i.host.IsLocal:
		title = fmt.Sprintf("%s (dieses Gerät)", title)
	case i.host.DeviceType != "":
		title = fmt.Sprintf("%s (%s)", title, i.host.DeviceType)
	}
	return title
}
func (i item) Description() string {
	return fmt.Sprintf("%s | %s | %s", i.host.Hostname, i.host.MAC, i.host.Vendor)
}
func (i item) FilterValue() string { return i.host.IP.String() + i.host.Hostname + i.host.Vendor }

type vendorItem string

func (v vendorItem) Title() string       { return string(v) }
func (v vendorItem) Description() string { return "" }
func (v vendorItem) FilterValue() string { return string(v) }

type model struct {
	list         list.Model
	scanner      *scanner.Scanner
	ifaceName    string
	scanning     bool
	configMode   bool
	portConfig   bool
	portErr      error
	filterMode   bool
	vendorList   list.Model
	allHosts     []scanner.Host
	textInput    textinput.Model
	spinner      spinner.Model
	progress     progress.Model
	help         help.Model
	keys         keyMap
	err          error
	width        int
	height       int
	total        int
	current      int
	progressChan chan struct{}
}

type scanResultMsg []scanner.Host
type progressMsg float64
type errMsg error

func (m model) Init() tea.Cmd {
	// Der Scan startet sofort. Ohne das oeffnet die App mit einer leeren
	// Liste, und man muss erst 's' druecken - beim Start per Doppelklick
	// ist das kein brauchbarer Einstieg.
	return tea.Batch(
		m.spinner.Tick,
		m.scanNetworkCmd(),
		waitForProgress(m.progressChan),
	)
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if m.portConfig {
			switch msg.String() {
			case "enter":
				ports, err := scanner.ParsePortList(m.textInput.Value())
				if err != nil {
					// Dialog bleibt offen - ein Tippfehler soll nicht in den
					// Fehlerbildschirm fuehren, der nur noch Beenden anbietet.
					m.portErr = err
					return m, nil
				}
				m.scanner.Ports = ports
				m.portErr = nil
				m.portConfig = false
				return m, nil
			case "esc":
				m.portConfig = false
				m.portErr = nil
				return m, nil
			}
			var cmd tea.Cmd
			m.textInput, cmd = m.textInput.Update(msg)
			return m, cmd
		}

		if m.configMode {
			switch msg.String() {
			case "enter":
				newTarget := m.textInput.Value()
				newScanner, err := scanner.NewScanner(m.ifaceName, newTarget)
				if err != nil {
					m.err = err
					m.configMode = false
					return m, nil
				}
				m.scanner = newScanner
				m.list.Title = fmt.Sprintf("Netzwerk Scanner (%s)", m.scanner.Target.String())
				m.configMode = false
				return m, nil
			case "esc":
				m.configMode = false
				return m, nil
			}
			var cmd tea.Cmd
			m.textInput, cmd = m.textInput.Update(msg)
			return m, cmd
		}

		if m.filterMode {
			switch msg.String() {
			case "enter":
				if m.vendorList.SelectedItem() == nil {
					m.filterMode = false
					return m, nil
				}
				selected := m.vendorList.SelectedItem().(vendorItem)
				m.filterMode = false
				var items []list.Item
				for _, h := range m.allHosts {
					if string(selected) == "Alle" || h.Vendor == string(selected) {
						items = append(items, item{host: h})
					}
				}
				m.list.SetItems(items)
				if string(selected) == "Alle" {
					m.list.Title = fmt.Sprintf("Netzwerk Scanner (%s)", m.scanner.Target.String())
				} else {
					m.list.Title = fmt.Sprintf("Filter: %s", string(selected))
				}
				return m, nil
			case "esc", "f":
				m.filterMode = false
				return m, nil
			}
			var cmd tea.Cmd
			m.vendorList, cmd = m.vendorList.Update(msg)
			return m, cmd
		}

		if m.list.FilterState() == list.Filtering {
			break
		}
		switch {
		case key.Matches(msg, m.keys.Quit):
			return m, tea.Quit
		case key.Matches(msg, m.keys.Scan):
			if !m.scanning {
				m.scanning = true
				m.current = 0
				m.total = m.scanner.IPCount()
				m.progress.SetPercent(0)
				return m, tea.Batch(
					m.spinner.Tick,
					m.scanNetworkCmd(),
					waitForProgress(m.progressChan),
				)
			}
		case key.Matches(msg, m.keys.Filter):
			if !m.scanning && len(m.allHosts) > 0 {
				m.filterMode = true
				vendors := make(map[string]bool)
				for _, h := range m.allHosts {
					vendors[h.Vendor] = true
				}
				var items []list.Item
				items = append(items, vendorItem("Alle"))
				for v := range vendors {
					items = append(items, vendorItem(v))
				}
				m.vendorList.SetItems(items)
				m.vendorList.Title = "Hersteller auswählen"
				return m, nil
			}
		case key.Matches(msg, m.keys.Config):
			if !m.scanning {
				m.configMode = true
				m.textInput.CharLimit = 18
				m.textInput.Width = 20
				m.textInput.SetValue(m.scanner.Target.String())
				m.textInput.CursorEnd()
				return m, textinput.Blink
			}
		case key.Matches(msg, m.keys.PortConfig):
			if !m.scanning {
				m.portConfig = true
				m.portErr = nil
				// Portlisten sind laenger als eine CIDR-Angabe
				m.textInput.CharLimit = 200
				m.textInput.Width = 60
				m.textInput.SetValue(scanner.FormatPortList(m.scanner.PortList()))
				m.textInput.CursorEnd()
				return m, textinput.Blink
			}
		case key.Matches(msg, m.keys.PortScan):
			if len(m.list.Items()) > 0 && !m.scanning {
				selected := m.list.SelectedItem().(item)
				m.scanning = true
				return m, tea.Batch(
					m.spinner.Tick,
					func() tea.Msg {
						ports := m.scanner.ScanPorts(context.Background(), selected.host.IP.String())
						selected.host.Ports = ports
						return selected
					},
				)
			}
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.help.Width = msg.Width

		// Spaltenbreiten berechnen (50/50 Split)
		leftColumnWidth := m.width / 2
		// Liste braucht Platz innerhalb der Spalte
		m.list.SetSize(leftColumnWidth-4, m.height-10)
		m.progress.Width = m.width - 8

	case progressMsg:
		m.current++
		pct := float64(m.current) / float64(m.total)
		var cmds []tea.Cmd
		cmds = append(cmds, m.progress.SetPercent(pct))
		// Immer weiter auf Fortschritt warten, bis der Scan abgeschlossen ist
		cmds = append(cmds, waitForProgress(m.progressChan))
		return m, tea.Batch(cmds...)

	case scanResultMsg:
		m.scanning = false
		m.allHosts = msg
		var items []list.Item
		for _, h := range msg {
			items = append(items, item{host: h})
		}
		m.list.SetItems(items)
		m.list.Title = fmt.Sprintf("Netzwerk Scanner (%s)", m.scanner.Target.String())

	case item:
		// Port scan result
		m.scanning = false
		for i, li := range m.list.Items() {
			if li.(item).host.IP == msg.host.IP {
				m.list.SetItem(i, msg)
				break
			}
		}

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case progress.FrameMsg:
		newProgressModel, cmd := m.progress.Update(msg)
		m.progress = newProgressModel.(progress.Model)
		return m, cmd

	case errMsg:
		m.err = msg
		m.scanning = false
	}

	var cmd tea.Cmd
	m.list, cmd = m.list.Update(msg)
	return m, cmd
}

func (m model) scanNetworkCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		hosts, err := m.scanner.ScanNetwork(ctx, func() {
			m.progressChan <- struct{}{}
		})

		if err != nil {
			return errMsg(err)
		}
		return scanResultMsg(hosts)
	}
}

func waitForProgress(ch chan struct{}) tea.Cmd {
	return func() tea.Msg {
		<-ch
		return progressMsg(0)
	}
}

func (m model) View() string {
	if m.err != nil {
		return fmt.Sprintf("\n  Error: %v\n\n  Press q to quit.", m.err)
	}

	var s string
	if m.portConfig {
		s = fmt.Sprintf(
			"\n  Portscan konfigurieren (z.B. 22,80,443 oder 8000-8010):\n\n  %s\n",
			m.textInput.View(),
		)
		if m.portErr != nil {
			s += "\n  " + lipgloss.NewStyle().Foreground(lipgloss.Color("203")).Render(m.portErr.Error()) + "\n"
		}
		s += "\n  (Enter zum Bestätigen, Esc zum Abbrechen)"
	} else if m.configMode {
		s = fmt.Sprintf(
			"\n  IP Range konfigurieren (CIDR Format):\n\n  %s\n\n  (Enter zum Bestätigen, Esc zum Abbrechen)",
			m.textInput.View(),
		)
	} else if m.filterMode {
		m.vendorList.SetSize(m.width-10, m.height-10)
		s = "\n" + docStyle.Render(m.vendorList.View())
	} else if m.scanning {
		if m.total > 0 {
			s = fmt.Sprintf("\n  %s Scanning... (%d/%d)\n\n  %s\n",
				m.spinner.View(), m.current, m.total, m.progress.View())
		} else {
			s = fmt.Sprintf("\n  %s Scanning...\n\n", m.spinner.View())
		}
	} else {
		leftColumnWidth := m.width / 2
		rightColumnWidth := m.width - leftColumnWidth

		// Liste rendern und in einen festen Block zwingen
		m.list.SetSize(leftColumnWidth-6, m.height-10)
		listContent := m.list.View()
		leftBlock := leftColumnStyle.
			Width(leftColumnWidth - 2).
			MaxWidth(leftColumnWidth - 2).
			Height(m.height - 8).
			MaxHeight(m.height - 8).
			Render(listContent)

		// Details rendern
		detailContent := m.renderDetail()
		rightBlock := detailStyle.
			Width(rightColumnWidth - 2).
			MaxWidth(rightColumnWidth - 2).
			Height(m.height - 8).
			MaxHeight(m.height - 8).
			Render(detailContent)

		// Manueller Trenner
		sepHeight := m.height - 8
		if sepHeight < 0 {
			sepHeight = 0
		}
		var sepBuilder strings.Builder
		for i := 0; i < sepHeight; i++ {
			if i > 0 {
				sepBuilder.WriteString("\n")
			}
			sepBuilder.WriteString("│")
		}
		separator := lipgloss.NewStyle().
			Foreground(lipgloss.Color("241")).
			Height(sepHeight).
			Render(sepBuilder.String())

		// Zusammenfügen der Spalten
		s = lipgloss.JoinHorizontal(lipgloss.Top, leftBlock, separator, rightBlock)
	}

	footer := helpStyle.Render(m.help.View(m.keys))
	return s + "\n" + footer
}

func (m model) renderDetail() string {
	if len(m.list.Items()) == 0 {
		return "\n  Keine Geräte gefunden.\n  Drücke 's' zum Scannen."
	}

	selected, ok := m.list.SelectedItem().(item)
	if !ok {
		return ""
	}

	emoji := deviceEmoji(selected.host)

	var sb strings.Builder
	// Wir nutzen runewidth, um sicherzugehen, dass die erste Zeile korrekt gerendert wird
	headerIP := lipgloss.NewStyle().Bold(true).Render(selected.host.IP.String())
	header := fmt.Sprintf("%s %s", emoji, headerIP)
	sb.WriteString(header + "\n")

	if selected.host.Hostname != "" {
		sb.WriteString(fmt.Sprintf("  Hostname: %s\n", selected.host.Hostname))
	}
	sb.WriteString(fmt.Sprintf("  MAC:      %s\n", selected.host.MAC))
	sb.WriteString(fmt.Sprintf("  Vendor:   %s\n", selected.host.Vendor))
	if selected.host.DeviceType != "" {
		sb.WriteString(fmt.Sprintf("  Typ:      %s\n", selected.host.DeviceType))
	}
	if selected.host.IsLocal {
		sb.WriteString("  Typ:      Dieses Gerät\n")
	}

	if len(selected.host.Services) > 0 {
		sb.WriteString("\n" + lipgloss.NewStyle().Underline(true).Render("Dienste:") + "\n")
		for _, srv := range selected.host.Services {
			sb.WriteString(fmt.Sprintf("  • %s\n", srv))
		}
	}

	if len(selected.host.Ports) > 0 {
		sb.WriteString("\n" + lipgloss.NewStyle().Underline(true).Render("Offene Ports:") + "\n")
		for _, p := range selected.host.Ports {
			sb.WriteString(fmt.Sprintf("  • %d/tcp (offen)\n", p.Number))
		}
	} else if !m.scanning {
		sb.WriteString("\n\n" + lipgloss.NewStyle().Foreground(lipgloss.Color("241")).Render("Drücke Enter für Portscan"))
	}

	return sb.String()
}

// StartApp initialisiert und startet die Bubble-Tea-Anwendung.
// iface ist das zu scannende Netzwerkinterface, target ist das Ziel-Subnetz im CIDR-Format.
func StartApp(iface string, target string) error {
	s, err := scanner.NewScanner(iface, target)
	if err != nil {
		return err
	}

	ti := textinput.New()
	ti.Placeholder = "192.168.1.0/24"
	ti.Focus()
	ti.CharLimit = 18
	ti.Width = 20

	l := list.New([]list.Item{}, list.NewDefaultDelegate(), 0, 0)
	l.Title = fmt.Sprintf("Netzwerk Scanner (%s)", s.Target.String())
	l.SetShowHelp(false) // Wir nutzen unsere eigene Hilfe-Zeile

	vl := list.New([]list.Item{}, list.NewDefaultDelegate(), 0, 0)
	vl.SetShowHelp(false)
	vl.SetShowTitle(true)

	m := model{
		list:         l,
		vendorList:   vl,
		scanner:      s,
		ifaceName:    iface,
		textInput:    ti,
		spinner:      spinner.New(spinner.WithSpinner(spinner.Dot)),
		progress:     progress.New(progress.WithDefaultGradient()),
		help:         help.New(),
		keys:         keys,
		progressChan: make(chan struct{}, 100),

		// Passend zum Auto-Scan in Init()
		scanning: true,
		total:    s.IPCount(),
	}

	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err = p.Run()
	return err
}

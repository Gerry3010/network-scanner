package ui

import (
	"strings"
	"testing"

	"network-scanner/scanner"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

func newTestModel() model {
	return model{
		scanner:   &scanner.Scanner{Ports: []int{22, 80, 443}},
		textInput: textinput.New(),
		keys:      keys,
		width:     120,
		height:    40,
	}
}

func send(m model, key tea.KeyMsg) model {
	next, _ := m.Update(key)
	return next.(model)
}

func typeText(m model, s string) model {
	m.textInput.SetValue(s)
	return m
}

var (
	keyP     = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}}
	keyEnter = tea.KeyMsg{Type: tea.KeyEnter}
	keyEsc   = tea.KeyMsg{Type: tea.KeyEsc}
)

func TestPortConfigDialogOpens(t *testing.T) {
	m := send(newTestModel(), keyP)

	if !m.portConfig {
		t.Fatal("'p' hat den Portscan-Dialog nicht geöffnet")
	}
	if got := m.textInput.Value(); got != "22,80,443" {
		t.Errorf("Eingabefeld = %q, erwartet die aktuelle Portliste", got)
	}

	view := m.View()
	if !strings.Contains(view, "Portscan konfigurieren") {
		t.Errorf("Dialog wird nicht angezeigt, View:\n%s", view)
	}
}

func TestPortConfigAcceptsInput(t *testing.T) {
	m := send(newTestModel(), keyP)
	m = typeText(m, "22,8000-8002")
	m = send(m, keyEnter)

	if m.portConfig {
		t.Error("Dialog sollte nach Enter geschlossen sein")
	}
	want := []int{22, 8000, 8001, 8002}
	got := m.scanner.PortList()
	if len(got) != len(want) {
		t.Fatalf("Ports = %v, erwartet %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Ports = %v, erwartet %v", got, want)
		}
	}
}

func TestPortConfigKeepsDialogOpenOnError(t *testing.T) {
	m := send(newTestModel(), keyP)
	m = typeText(m, "22,nonsense")
	m = send(m, keyEnter)

	if !m.portConfig {
		t.Error("Dialog sollte bei fehlerhafter Eingabe offen bleiben")
	}
	if m.portErr == nil {
		t.Error("es sollte ein Fehler gesetzt sein")
	}
	if m.err != nil {
		t.Error("der Fehlerbildschirm darf dafür nicht ausgelöst werden")
	}
	if !strings.Contains(m.View(), "keine Portnummer") {
		t.Errorf("Fehlermeldung fehlt in der Ansicht:\n%s", m.View())
	}

	// Die bisherige Konfiguration bleibt unangetastet
	if len(m.scanner.PortList()) != 3 {
		t.Errorf("Portliste wurde trotz Fehler geändert: %v", m.scanner.PortList())
	}
}

func TestPortConfigEscapeCancels(t *testing.T) {
	m := send(newTestModel(), keyP)
	m = typeText(m, "1,2,3")
	m = send(m, keyEsc)

	if m.portConfig {
		t.Error("Esc sollte den Dialog schließen")
	}
	if len(m.scanner.PortList()) != 3 || m.scanner.PortList()[0] != 22 {
		t.Errorf("Esc darf die Ports nicht ändern, bekam %v", m.scanner.PortList())
	}
}

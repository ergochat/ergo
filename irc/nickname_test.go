// Copyright (c) 2026 happpy
// released under the MIT license

package irc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeNickReservationTestConfig(t *testing.T, nickReservationYAML string) string {
	t.Helper()
	dir := t.TempDir()
	yamlText := `
network:
    name: ErgoTest
server:
    name: ergo.test
    casemapping: ascii
    listeners:
        "127.0.0.1:6667":
    max-sendq: 96k
datastore:
    path: ` + filepath.Join(dir, "db") + `
limits:
    nicklen: 32
    channellen: 64
    awaylen: 390
    kicklen: 390
    topiclen: 390
accounts:
    nick-reservation:
` + nickReservationYAML
	filename := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(filename, []byte(yamlText), 0600); err != nil {
		t.Fatal(err)
	}
	return filename
}

func TestNickReservationDisallowRegexesConfig(t *testing.T) {
	filename := writeNickReservationTestConfig(t, `        disallow-regexes:
            - '^Guest-[0-9]+$'
            - '^admin$'
`)
	config, err := LoadConfig(filename)
	if err != nil {
		t.Fatalf("unexpected config error: %v", err)
	}
	if len(config.Accounts.NickReservation.disallowRegexes) != 2 {
		t.Fatalf("expected 2 compiled disallow-regexes, got %d", len(config.Accounts.NickReservation.disallowRegexes))
	}
	// the single-quoted YAML scalars must reach regexp.Compile unchanged:
	if got := config.Accounts.NickReservation.DisallowRegexes[0]; got != `^Guest-[0-9]+$` {
		t.Fatalf("unexpected first pattern: %q", got)
	}

	filename = writeNickReservationTestConfig(t, `        disallow-regexes:
            - '^bad['
`)
	if _, err := LoadConfig(filename); err == nil || !strings.Contains(err.Error(), "disallow-regexes") {
		t.Fatalf("expected a disallow-regexes config error, got %v", err)
	}
}

func TestNicknameDisallowRegexes(t *testing.T) {
	filename := writeNickReservationTestConfig(t, `        enabled: true
        force-guest-format: true
        disallow-regexes:
            - '^bad'
            - '^admin$'
`)
	config, err := LoadConfig(filename)
	if err != nil {
		t.Fatalf("unexpected config error: %v", err)
	}
	server := &Server{name: config.Server.Name}
	server.config.Store(config)
	server.clients.Initialize()
	server.accounts.server = server
	newClient := func() *Client { return &Client{server: server} }

	// the disallow-regexes apply to the requested nickname, before
	// force-guest-format renames it:
	if nick, err, _ := server.clients.SetNick(newClient(), nil, "badguy", false); err != errNicknameInvalid {
		t.Fatalf("badguy: expected errNicknameInvalid, got nick=%q err=%v", nick, err)
	}
	// matching also considers the casefolded nickname:
	if nick, err, _ := server.clients.SetNick(newClient(), nil, "Admin", false); err != errNicknameInvalid {
		t.Fatalf("Admin: expected errNicknameInvalid, got nick=%q err=%v", nick, err)
	}
	// a dry run, as performed by account registration under
	// force-guest-format, rejects the disallowed account name:
	if nick, err, _ := server.clients.SetNick(newClient(), nil, "admin", true); err != errNicknameInvalid {
		t.Fatalf("admin dry run: expected errNicknameInvalid, got nick=%q err=%v", nick, err)
	}
	if nick, err, _ := server.clients.SetNick(newClient(), nil, "katie", true); err != nil || nick != "" {
		t.Fatalf("katie dry run: got nick=%q err=%v", nick, err)
	}
	// other nicknames still get the guest format:
	if nick, err, _ := server.clients.SetNick(newClient(), nil, "katie", false); err != nil || nick != "Guest-katie" {
		t.Fatalf("katie: expected Guest-katie, got nick=%q err=%v", nick, err)
	}
	if nick, err, _ := server.clients.SetNick(newClient(), nil, "notbad", false); err != nil || nick != "Guest-notbad" {
		t.Fatalf("notbad: expected Guest-notbad, got nick=%q err=%v", nick, err)
	}
}

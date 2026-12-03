// Copyright (c) 2026 Ergo contributors
// released under the MIT license

package irc

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ergochat/ergo/irc/custime"
	"github.com/ergochat/ergo/irc/email"
	"github.com/ergochat/ergo/irc/languages"
	"github.com/ergochat/ergo/irc/logger"
	"github.com/tidwall/buntdb"
)

func TestNsSendpassEmailError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("421 4.7.0 rate limit exceeded for secret@example.com\r\n"))
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)

	store, err := buntdb.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory buntdb: %v", err)
	}
	defer store.Close()

	lm, err := languages.NewManager(false, "", "")
	if err != nil {
		t.Fatalf("failed to create language manager: %v", err)
	}
	logMgr, err := logger.NewManager(nil)
	if err != nil {
		t.Fatalf("failed to create logger manager: %v", err)
	}

	cfg := &Config{
		languageManager: lm,
	}
	cfg.Accounts.Registration.EmailVerification = email.MailtoConfig{
		Enabled:    true,
		Sender:     "noreply@ergo.test",
		HeloDomain: "ergo.test",
		Protocol:   "tcp",
		Timeout:    5 * time.Second,
		MTAReal: email.MTAConfig{
			Server: "127.0.0.1",
			Port:   tcpAddr.Port,
		},
	}
	cfg.Accounts.Registration.EmailVerification.PasswordReset.Enabled = true
	cfg.Accounts.Registration.EmailVerification.PasswordReset.Timeout = custime.Duration(time.Minute)

	server := &Server{
		name:   "ergo.test",
		store:  store,
		logger: logMgr,
	}
	server.config.Store(cfg)
	server.accounts.Initialize(server)

	settingsBytes, err := json.Marshal(AccountSettings{Email: "secret@example.com"})
	if err != nil {
		t.Fatalf("failed to marshal account settings: %v", err)
	}
	err = store.Update(func(tx *buntdb.Tx) error {
		tx.Set(fmt.Sprintf(keyAccountExists, "alice"), "1", nil)
		tx.Set(fmt.Sprintf(keyAccountName, "alice"), "alice", nil)
		tx.Set(fmt.Sprintf(keyAccountCredentials, "alice"), `{}`, nil)
		tx.Set(fmt.Sprintf(keyAccountVerified, "alice"), "1", nil)
		tx.Set(fmt.Sprintf(keyAccountSettings, "alice"), string(settingsBytes), nil)
		return nil
	})
	if err != nil {
		t.Fatalf("failed to seed account: %v", err)
	}

	client := &Client{
		server:         server,
		nick:           "requester",
		nickCasefolded: "requester",
	}
	session := &Session{
		client: client,
	}
	rb := NewResponseBuffer(session)

	nsSendpassHandler(nickservService, server, client, "sendpass", []string{"alice"}, rb)
	<-done

	if len(rb.messages) != 1 {
		t.Fatalf("expected 1 notice message, got %d", len(rb.messages))
	}
	msg := rb.messages[0]
	if msg.Command != "NOTICE" {
		t.Fatalf("expected NOTICE command, got %q", msg.Command)
	}
	if len(msg.Params) < 2 {
		t.Fatalf("expected at least 2 params, got %v", msg.Params)
	}
	got := msg.Params[1]
	want := "An error occurred; if you self-host your email, check your logs."
	if got != want {
		t.Errorf("unexpected notice text:\n got: %q\nwant: %q", got, want)
	}
	if strings.Contains(got, "secret@example.com") || strings.Contains(got, "rate limit") {
		t.Errorf("notice text leaked SMTP error details: %q", got)
	}
}

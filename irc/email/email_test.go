package email

import (
	"net/mail"
	"testing"
)

func TestComposeMailHeaders(t *testing.T) {
	config := MailtoConfig{Sender: "admin@example.com"}
	message := ComposeMail(config, "user@example.com", "Verify your account")
	parsed, err := mail.ReadMessage(&message)
	if err != nil {
		t.Fatal(err)
	}

	expected := map[string]string{
		"MIME-Version":   "1.0",
		"Content-Type":   "text/plain; charset=UTF-8",
		"Auto-Submitted": "auto-generated",
	}
	for name, value := range expected {
		if actual := parsed.Header.Get(name); actual != value {
			t.Errorf("header %s: expected `%s`, got `%s`", name, value, actual)
		}
	}
}

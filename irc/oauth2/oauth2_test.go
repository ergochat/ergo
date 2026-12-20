package oauth2

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func introspectAgainst(t *testing.T, operClaim, response string) (username, oper string, err error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(response))
	}))
	defer server.Close()

	config := OAuth2BearerConfig{
		Enabled:              true,
		IntrospectionURL:     server.URL,
		IntrospectionTimeout: 5 * time.Second,
		OperClaim:            operClaim,
	}
	return config.Introspect(context.Background(), "token")
}

func TestIntrospectOperClaim(t *testing.T) {
	username, oper, err := introspectAgainst(t, "irc_oper", `{"active": true, "username": "alice", "irc_oper": "admin"}`)
	if err != nil || username != "alice" || oper != "admin" {
		t.Errorf("got %q, %q, %v; want alice, admin, nil", username, oper, err)
	}
}

func TestIntrospectOperClaimAbsentOrInvalid(t *testing.T) {
	responses := []string{
		`{"active": true, "username": "alice"}`,
		`{"active": true, "username": "alice", "irc_oper": ["admin"]}`,
		`{"active": true, "username": "alice", "irc_oper": null}`,
	}
	for _, response := range responses {
		username, oper, err := introspectAgainst(t, "irc_oper", response)
		if err != nil || username != "alice" || oper != "" {
			t.Errorf("%s: got %q, %q, %v; want alice, empty, nil", response, username, oper, err)
		}
	}
}

func TestIntrospectOperClaimDisabled(t *testing.T) {
	_, oper, err := introspectAgainst(t, "", `{"active": true, "username": "alice", "irc_oper": "admin"}`)
	if err != nil || oper != "" {
		t.Errorf("got %q, %v; want empty, nil", oper, err)
	}
}

func TestIntrospectInactive(t *testing.T) {
	_, oper, err := introspectAgainst(t, "irc_oper", `{"active": false, "username": "alice", "irc_oper": "admin"}`)
	if err != ErrInvalidToken || oper != "" {
		t.Errorf("got %q, %v; want empty, ErrInvalidToken", oper, err)
	}
}

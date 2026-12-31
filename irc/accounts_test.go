package irc

import (
	"testing"

	"github.com/tidwall/buntdb"
)

func TestUnregisterEraseGroupedNickDoesNotDropProtection(t *testing.T) {
	store, err := buntdb.Open(":memory:")
	if err != nil {
		t.Fatalf("open in-memory buntdb: %v", err)
	}
	defer store.Close()

	cfg := &Config{}
	cfg.Accounts.NickReservation.Enabled = true
	cfg.Accounts.NickReservation.Method = NickEnforcementStrict

	server := &Server{
		store: store,
	}
	server.config.Store(cfg)

	am := &AccountManager{
		server:            server,
		nickToAccount:     make(map[string]string),
		skeletonToAccount: make(map[string]string),
		accountToMethod:   make(map[string]NickEnforcementMethod),
	}

	// Simulate registered account "alice" with grouped nick "alice2".
	err = store.Update(func(tx *buntdb.Tx) error {
		tx.Set("account.exists alice", "1", nil)
		tx.Set("account.name alice", "Alice", nil)
		tx.Set("account.verified alice", "1", nil)
		tx.Set("account.additionalnicks alice", "Alice2", nil)
		return nil
	})
	if err != nil {
		t.Fatalf("seed account: %v", err)
	}
	aliceSkel, _ := Skeleton("Alice")
	alice2Skel, _ := Skeleton("Alice2")
	am.nickToAccount["alice"] = "alice"
	am.skeletonToAccount[aliceSkel] = "alice"
	am.nickToAccount["alice2"] = "alice"
	am.skeletonToAccount[alice2Skel] = "alice"

	// Calling Unregister("Alice2", true) (as NS ERASE does on a grouped nick)
	// must NOT remove alice2 from nickToAccount or skeletonToAccount.
	if err := am.Unregister("Alice2", true); err != errAccountDoesNotExist {
		t.Fatalf("Unregister(Alice2, true) err = %v, want %v", err, errAccountDoesNotExist)
	}

	if got := am.nickToAccount["alice2"]; got != "alice" {
		t.Fatalf("nickToAccount[alice2] = %q, want %q", got, "alice")
	}
	if got := am.skeletonToAccount[alice2Skel]; got != "alice" {
		t.Fatalf("skeletonToAccount[%q] = %q, want %q", alice2Skel, got, "alice")
	}
	if got := am.nickToAccount["alice"]; got != "alice" {
		t.Fatalf("nickToAccount[alice] = %q, want %q", got, "alice")
	}

	// Erasing the actual owner account still removes both alice and alice2.
	if err := am.Unregister("Alice", true); err != nil {
		t.Fatalf("Unregister(Alice, true) unexpected err: %v", err)
	}
	if _, ok := am.nickToAccount["alice"]; ok {
		t.Error("expected alice to be removed from nickToAccount")
	}
	if _, ok := am.nickToAccount["alice2"]; ok {
		t.Error("expected grouped nick alice2 to be removed when owner account is erased")
	}
}

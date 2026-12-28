// released under the MIT license

package irc

import (
	"fmt"
	"testing"

	"github.com/tidwall/buntdb"
)

func newUnregisterTestManager(t *testing.T) *AccountManager {
	t.Helper()
	store, err := buntdb.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	server := &Server{store: store}
	server.config.Store(&Config{})
	am := &AccountManager{}
	am.accountToClients = make(map[string][]*Client)
	am.nickToAccount = make(map[string]string)
	am.skeletonToAccount = make(map[string]string)
	am.accountToMethod = make(map[string]NickEnforcementMethod)
	am.server = server
	return am
}

// NS ERASE with a nick that is grouped to another account (not an account name)
// must not remove the nick's protection from the owning account.
func TestEraseGroupedNickKeepsOwner(t *testing.T) {
	am := newUnregisterTestManager(t)
	am.nickToAccount["othernick"] = "owner"

	if err := am.Unregister("othernick", true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if am.nickToAccount["othernick"] != "owner" {
		t.Errorf("grouped nick lost its owner: %q", am.nickToAccount["othernick"])
	}
}

// erasing an account's own name still releases the name.
func TestEraseOwnAccountReleasesName(t *testing.T) {
	am := newUnregisterTestManager(t)
	am.server.store.Update(func(tx *buntdb.Tx) error {
		tx.Set(fmt.Sprintf(keyAccountExists, "alice"), "1", nil)
		tx.Set(fmt.Sprintf(keyAccountName, "alice"), "alice", nil)
		return nil
	})
	skel, _ := Skeleton("alice")
	am.nickToAccount["alice"] = "alice"
	am.skeletonToAccount[skel] = "alice"

	if err := am.Unregister("alice", true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := am.nickToAccount["alice"]; ok {
		t.Error("account name still reserved after erase")
	}
	if _, ok := am.skeletonToAccount[skel]; ok {
		t.Error("account skeleton still reserved after erase")
	}
}

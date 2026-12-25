// Copyright (c) 2026 Ergo contributors
// released under the MIT license

package irc

import (
	"fmt"
	"testing"

	"github.com/tidwall/buntdb"
)

func TestEraseAccount(t *testing.T) {
	store, err := buntdb.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	server := &Server{store: store}
	server.config.Store(&Config{})
	am := &server.accounts
	am.server = server
	am.accountToClients = make(map[string][]*Client)
	// `alt` is a grouped nick belonging to `alice`, not an account
	am.nickToAccount = map[string]string{"alice": "alice", "alt": "alice"}
	am.skeletonToAccount = make(map[string]string)
	for _, nick := range []string{"Alice", "alt"} {
		// skeletons are computed from the unfolded name
		skeleton, err := Skeleton(nick)
		if err != nil {
			t.Fatal(err)
		}
		am.skeletonToAccount[skeleton] = "alice"
	}

	err = store.Update(func(tx *buntdb.Tx) error {
		tx.Set(fmt.Sprintf(keyAccountExists, "alice"), "1", nil)
		tx.Set(fmt.Sprintf(keyAccountName, "alice"), "Alice", nil)
		tx.Set(fmt.Sprintf(keyAccountAdditionalNicks, "alice"), "alt", nil)
		// previously unregistered account, the name is still reserved
		tx.Set(fmt.Sprintf(keyAccountUnregistered, "bob"), "Bob", nil)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	assertEqual(am.Unregister("nobody", true), errAccountDoesNotExist)

	// erasing a name that isn't an account must not affect nick reservations
	assertEqual(am.Unregister("alt", true), errAccountDoesNotExist)
	assertEqual(am.nickToAccount["alt"], "alice")

	// the first erase succeeds, repeating it reports the missing account
	for _, name := range []string{"Alice", "Bob"} {
		assertEqual(am.Unregister(name, true), nil)
		assertEqual(am.Unregister(name, true), errAccountDoesNotExist)
	}
	assertEqual(len(am.nickToAccount), 0)
	assertEqual(len(am.skeletonToAccount), 0)
}

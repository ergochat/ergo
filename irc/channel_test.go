package irc

import "testing"

func TestTransferOfferClearedOnUnregister(t *testing.T) {
	channel := &Channel{}
	channel.initializeLists()
	bob := &Client{account: "bob"}

	if err := channel.SetRegistered("alice"); err != nil {
		t.Fatal(err)
	}
	if status, err := channel.Transfer(nil, "bob", false); status != channelTransferPending || err != nil {
		t.Fatalf("unexpected transfer result: %v, %v", status, err)
	}
	channel.SetUnregistered("alice")
	if channel.transferPendingTo != "" {
		t.Fatalf("transfer to %s still pending after unregistration", channel.transferPendingTo)
	}

	if err := channel.AcceptTransfer(bob); err != errChannelTransferNotOffered {
		t.Errorf("accepted stale transfer of unregistered channel: %v", err)
	}
	if err := channel.SetRegistered("carol"); err != nil {
		t.Fatal(err)
	}
	if err := channel.AcceptTransfer(bob); err != errChannelTransferNotOffered {
		t.Errorf("accepted stale transfer of re-registered channel: %v", err)
	}
	if founder := channel.Founder(); founder != "carol" {
		t.Errorf("expected founder carol, got %s", founder)
	}
}

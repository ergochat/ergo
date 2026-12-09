// Copyright (c) 2026 Merilynn Paisley
// released under the MIT license

package irc

import (
	"testing"
	"time"

	"github.com/ergochat/ergo/irc/modes"
)

const (
	accessTestChannel = "#test"
	accessTestAccount = "alice"
	accessTestFounder = "bob"
	accessTestNUH     = "alice!~alice@example.com"
)

func newAccessTestServer(serverSetting PersistentStatus, queryCutoff HistoryCutoff) *Server {
	server := &Server{name: "ergo.test"}
	server.defcon.Store(5)
	config := &Config{}
	config.History.Enabled = true
	config.History.ChannelLength = 16
	config.History.Restrictions.NonmemberQueries = serverSetting
	config.History.Restrictions.queryCutoff = queryCutoff
	server.config.Store(config)
	return server
}

func newAccessTestChannel(server *Server, setting PersistentStatus) *Channel {
	channel := &Channel{
		name:           accessTestChannel,
		nameCasefolded: accessTestChannel,
		server:         server,
		members:        make(MemberSet),
		createdTime:    time.Now().UTC(),
	}
	channel.initializeLists()
	channel.history.Initialize(16, 0)
	channel.settings.NonmemberQueries = setting
	return channel
}

func newAccessTestClient(server *Server, account string) *Client {
	return &Client{
		server:             server,
		nick:               "alice",
		nickCasefolded:     "alice",
		nickMaskString:     accessTestNUH,
		nickMaskCasefolded: accessTestNUH,
		account:            account,
		accountName:        account,
	}
}

func TestHistoryAccessSettings(t *testing.T) {
	cases := []struct {
		registered bool
		server     PersistentStatus
		channel    PersistentStatus
		want       bool
	}{
		{true, PersistentDisabled, PersistentUnspecified, false},
		{true, PersistentDisabled, PersistentMandatory, false},
		{true, PersistentOptIn, PersistentUnspecified, false},
		{true, PersistentOptIn, PersistentMandatory, true},
		{true, PersistentOptIn, PersistentDisabled, false},
		{true, PersistentOptOut, PersistentUnspecified, true},
		{true, PersistentOptOut, PersistentMandatory, true},
		{true, PersistentOptOut, PersistentDisabled, false},
		{true, PersistentMandatory, PersistentUnspecified, true},
		{true, PersistentMandatory, PersistentDisabled, true},

		{false, PersistentDisabled, PersistentUnspecified, false},
		{false, PersistentOptIn, PersistentUnspecified, false},
		{false, PersistentOptOut, PersistentUnspecified, false},
		{false, PersistentOptOut, PersistentMandatory, false},
		{false, PersistentMandatory, PersistentUnspecified, true},
	}

	for _, tc := range cases {
		server := newAccessTestServer(tc.server, HistoryCutoffNone)
		channel := newAccessTestChannel(server, tc.channel)
		if tc.registered {
			channel.registeredFounder = accessTestFounder
		}
		client := newAccessTestClient(server, accessTestAccount)
		got := channel.nonmemberCanQueryHistory(client, server.Config())
		if got != tc.want {
			t.Errorf("registered=%t server=%s channel=%s: got %t, want %t", tc.registered,
				persistentStatusToString(tc.server), persistentStatusToString(tc.channel), got, tc.want)
		}
	}
}

func TestHistoryAccessJoinModes(t *testing.T) {
	cases := []struct {
		name    string
		account string
		setup   func(*Channel, *Client)
		want    bool
	}{
		{"no restrictions", accessTestAccount, func(*Channel, *Client) {}, true},
		{"anonymous user", "", func(*Channel, *Client) {}, true},

		{"key", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.key = "hunter2"
		}, false},
		{"invite only", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.flags.SetMode(modes.InviteOnly, true)
		}, false},
		{"secret", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.flags.SetMode(modes.Secret, true)
		}, false},
		{"banned", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.lists[modes.BanMask].Add("*!*@example.com", "", "")
		}, false},
		{"registered only, anonymous", "", func(ch *Channel, _ *Client) {
			ch.flags.SetMode(modes.RegisteredOnly, true)
		}, false},
		{"registered only, logged in", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.flags.SetMode(modes.RegisteredOnly, true)
		}, true},

		{"invite only, invex", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.flags.SetMode(modes.InviteOnly, true)
			ch.lists[modes.InviteMask].Add("*!*@example.com", "", "")
		}, true},
		{"invite only, invited", accessTestAccount, func(ch *Channel, c *Client) {
			ch.flags.SetMode(modes.InviteOnly, true)
			c.Invite(ch.nameCasefolded, ch.createdTime)
		}, true},
		{"banned, ban exception", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.lists[modes.BanMask].Add("*!*@example.com", "", "")
			ch.lists[modes.ExceptMask].Add("*!*@example.com", "", "")
		}, true},
		{"invite only, voice", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.flags.SetMode(modes.InviteOnly, true)
			ch.accountToUMode[accessTestAccount] = modes.Voice
		}, true},
		{"banned, voice", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.lists[modes.BanMask].Add("*!*@example.com", "", "")
			ch.accountToUMode[accessTestAccount] = modes.Voice
		}, false},

		{"all restrictions, founder", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.registeredFounder = accessTestAccount
			ch.key = "hunter2"
			ch.flags.SetMode(modes.InviteOnly, true)
			ch.flags.SetMode(modes.Secret, true)
			ch.lists[modes.BanMask].Add("*!*@example.com", "", "")
		}, true},
		{"all restrictions, halfop", accessTestAccount, func(ch *Channel, _ *Client) {
			ch.accountToUMode[accessTestAccount] = modes.Halfop
			ch.key = "hunter2"
			ch.flags.SetMode(modes.InviteOnly, true)
			ch.flags.SetMode(modes.Secret, true)
			ch.lists[modes.BanMask].Add("*!*@example.com", "", "")
		}, true},
	}

	for _, tc := range cases {
		server := newAccessTestServer(PersistentMandatory, HistoryCutoffNone)
		channel := newAccessTestChannel(server, PersistentUnspecified)
		client := newAccessTestClient(server, tc.account)
		tc.setup(channel, client)
		got := channel.nonmemberCanQueryHistory(client, server.Config())
		if got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestHistoryAccessKeepsInvite(t *testing.T) {
	server := newAccessTestServer(PersistentMandatory, HistoryCutoffNone)
	channel := newAccessTestChannel(server, PersistentUnspecified)
	channel.flags.SetMode(modes.InviteOnly, true)
	client := newAccessTestClient(server, accessTestAccount)
	client.Invite(channel.nameCasefolded, channel.createdTime)

	if !channel.nonmemberCanQueryHistory(client, server.Config()) {
		t.Fatal("invited nonmember should be able to query history")
	}
	if !client.CheckInvited(channel.nameCasefolded, channel.createdTime) {
		t.Error("querying history should not use up the invite")
	}
}

func TestHistoryAccessSequence(t *testing.T) {
	cases := []struct {
		name    string
		server  PersistentStatus
		cutoff  HistoryCutoff
		wantSeq bool
	}{
		{"disabled", PersistentDisabled, HistoryCutoffNone, false},
		{"enabled", PersistentMandatory, HistoryCutoffNone, true},
		{"enabled, join-time cutoff", PersistentMandatory, HistoryCutoffJoinTime, false},
	}

	for _, tc := range cases {
		server := newAccessTestServer(tc.server, tc.cutoff)
		channel := newAccessTestChannel(server, PersistentUnspecified)
		client := newAccessTestClient(server, accessTestAccount)
		_, seq, err := server.GetHistorySequence(channel, client, "")
		if tc.wantSeq && (err != nil || seq == nil) {
			t.Errorf("%s: expected a sequence, got seq=%v err=%v", tc.name, seq, err)
		}
		if !tc.wantSeq && (err != errInsufficientPrivs || seq != nil) {
			t.Errorf("%s: expected errInsufficientPrivs, got seq=%v err=%v", tc.name, seq, err)
		}
	}
}

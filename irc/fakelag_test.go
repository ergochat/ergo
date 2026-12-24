// Copyright (c) 2018 Shivaram Lingamneni <slingamn@cs.stanford.edu>
// released under the MIT license

package irc

import (
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ergochat/irc-go/ircmsg"

	"github.com/ergochat/ergo/irc/languages"
	"github.com/ergochat/ergo/irc/logger"
	"github.com/ergochat/ergo/irc/utils"
)

type mockTime struct {
	now              time.Time
	sleepList        []time.Duration
	lastCheckedSleep int
}

func (mt *mockTime) Now() (now time.Time) {
	return mt.now
}

func (mt *mockTime) Sleep(dur time.Duration) {
	mt.sleepList = append(mt.sleepList, dur)
	mt.pause(dur)
}

func (mt *mockTime) pause(dur time.Duration) {
	mt.now = mt.now.Add(dur)
}

func (mt *mockTime) lastSleep() (slept bool, duration time.Duration) {
	if mt.lastCheckedSleep == len(mt.sleepList)-1 {
		slept = false
		return
	}

	slept = true
	mt.lastCheckedSleep += 1
	duration = mt.sleepList[mt.lastCheckedSleep]
	return
}

func newFakelagForTesting(window time.Duration, burstLimit uint, throttleMessagesPerWindow uint, cooldown time.Duration) (*Fakelag, *mockTime) {
	fl := Fakelag{}
	fl.config = FakelagConfig{
		Enabled:           true,
		Window:            window,
		BurstLimit:        burstLimit,
		MessagesPerWindow: throttleMessagesPerWindow,
		Cooldown:          cooldown,
	}
	mt := new(mockTime)
	mt.now, _ = time.Parse("Mon Jan 2 15:04:05 -0700 MST 2006", "Mon Jan 2 15:04:05 -0700 MST 2006")
	mt.lastCheckedSleep = -1
	fl.nowFunc = mt.Now
	fl.sleepFunc = mt.Sleep
	return &fl, mt
}

func TestFakelag(t *testing.T) {
	window, _ := time.ParseDuration("1s")
	fl, mt := newFakelagForTesting(window, 3, 2, window)

	fl.Touch("")
	slept, _ := mt.lastSleep()
	if slept {
		t.Fatalf("should not have slept")
	}

	interval, _ := time.ParseDuration("100ms")
	for i := 0; i < 2; i++ {
		mt.pause(interval)
		fl.Touch("")
		slept, _ := mt.lastSleep()
		if slept {
			t.Fatalf("should not have slept")
		}
	}

	mt.pause(interval)
	fl.Touch("")
	if fl.state != FakelagThrottled {
		t.Fatalf("should be throttled")
	}
	slept, duration := mt.lastSleep()
	if !slept {
		t.Fatalf("should have slept due to fakelag")
	}
	expected, _ := time.ParseDuration("400ms")
	if duration != expected {
		t.Fatalf("incorrect sleep time: %v != %v", expected, duration)
	}

	// send another message without a pause; we should have to sleep for 500 msec
	fl.Touch("")
	if fl.state != FakelagThrottled {
		t.Fatalf("should be throttled")
	}
	slept, duration = mt.lastSleep()
	expected, _ = time.ParseDuration("500ms")
	if duration != expected {
		t.Fatalf("incorrect sleep time: %v != %v", duration, expected)
	}

	mt.pause(interval * 6)
	fl.Touch("")
	if fl.state != FakelagThrottled {
		t.Fatalf("should still be throttled")
	}
	slept, duration = mt.lastSleep()
	if duration != 0 {
		t.Fatalf("we paused for long enough that we shouldn't sleep here")
	}

	mt.pause(window * 2)
	fl.Touch("")
	if fl.state != FakelagBursting {
		t.Fatalf("should be bursting again")
	}
	slept, _ = mt.lastSleep()
	if slept {
		t.Fatalf("should not have slept")
	}
}

func TestSuspend(t *testing.T) {
	window, _ := time.ParseDuration("1s")
	fl, _ := newFakelagForTesting(window, 3, 2, window)
	assertEqual(fl.config.Enabled, true)

	// suspend idempotently disables
	fl.Suspend()
	assertEqual(fl.config.Enabled, false)
	fl.Suspend()
	assertEqual(fl.config.Enabled, false)
	// unsuspend idempotently enables
	fl.Unsuspend()
	assertEqual(fl.config.Enabled, true)
	fl.Unsuspend()
	assertEqual(fl.config.Enabled, true)
	fl.Suspend()
	assertEqual(fl.config.Enabled, false)

	fl2, _ := newFakelagForTesting(window, 3, 2, window)
	fl2.config.Enabled = false

	// if we were never enabled, suspend and unsuspend are both no-ops
	fl2.Suspend()
	assertEqual(fl2.config.Enabled, false)
	fl2.Suspend()
	assertEqual(fl2.config.Enabled, false)
	fl2.Unsuspend()
	assertEqual(fl2.config.Enabled, false)
	fl2.Unsuspend()
	assertEqual(fl2.config.Enabled, false)
}

// returns two sessions of the same client; the client can oper up without a password
func newSessionsForFakelagTesting(t *testing.T) (session, otherSession *Session) {
	lm, err := languages.NewManager(false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	lg, err := logger.NewManager(nil)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{name: "ergo.test", logger: lg}
	server.config.Store(&Config{
		languageManager: lm,
		// the burst limit is high enough that we never actually sleep
		Fakelag: FakelagConfig{Enabled: true, Window: time.Second, BurstLimit: 1 << 20, Cooldown: time.Second},
		operators: map[string]*Oper{
			"admin": {
				Name:   "admin",
				Class:  &OperClass{Capabilities: utils.SetLiteral("nofakelag")},
				Certfp: "f00f",
			},
		},
	})
	server.clients.Initialize()

	client := &Client{server: server, nick: "alice", nickCasefolded: "alice"}
	server.clients.byNick["alice"] = client
	for range 2 {
		// a closed socket silently drops everything that's written to it
		socket := &Socket{closed: true, finalized: true}
		session := &Session{client: client, certfp: "f00f", socket: socket}
		session.resetFakelag()
		client.sessions = append(client.sessions, session)
	}
	return client.sessions[0], client.sessions[1]
}

// #2519: a change in operator status affects the fakelag of all the client's sessions,
// including the ones that are processing commands on their own goroutines at the time
func TestFakelagOperChange(t *testing.T) {
	oper := func(session *Session) {
		msg := ircmsg.MakeMessage(nil, "", "OPER", "admin")
		operHandler(session.client.server, session.client, msg, NewResponseBuffer(session))
	}
	apiDeoper := func(session *Session) {
		api := &ergoAPI{server: session.client.server}
		request := httptest.NewRequest("POST", "/v1/deoper", strings.NewReader(`{"nickname": "alice"}`))
		api.handleDeoper(httptest.NewRecorder(), request)
	}

	testChange := func(session, otherSession *Session, change func(*Session), enabled bool) {
		var wg sync.WaitGroup
		wg.Go(func() {
			for range 100 {
				otherSession.touchFakelag("PING")
			}
		})
		change(session)
		wg.Wait()

		// the change must be in effect as of the next command
		for _, s := range []*Session{session, otherSession} {
			s.fakelag.lastTouch = time.Time{}
			s.touchFakelag("PING")
			// lastTouch is only updated if fakelag is enabled
			assertEqual(!s.fakelag.lastTouch.IsZero(), enabled)
		}
	}

	t.Run("OPER", func(t *testing.T) {
		session, otherSession := newSessionsForFakelagTesting(t)
		testChange(session, otherSession, oper, false)
	})

	t.Run("deoper API", func(t *testing.T) {
		session, otherSession := newSessionsForFakelagTesting(t)
		oper(session)
		testChange(session, otherSession, apiDeoper, true)
	})
}

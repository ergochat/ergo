package irc

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ergochat/ergo/irc/utils"
)

func TestZncParsePlaybackTargets(t *testing.T) {
	for _, tc := range []struct {
		input    string
		channels []string
		nicks    []string
	}{
		{"bob", nil, []string{"bob"}},
		{"bob,bob,bob", nil, []string{"bob"}},
		// duplicates are detected after casefolding; the requested order is kept
		{"Carol,bob,CAROL,Bob,alice", nil, []string{"carol", "bob", "alice"}},
		{"#Ergo,bob,#ergo,#chat,BOB", []string{"#ergo", "#chat"}, []string{"bob"}},
		// invalid names are skipped
		{",bob,,*,bob,", nil, []string{"bob"}},
		{"", nil, nil},
	} {
		channels, nicks := zncParsePlaybackTargets(tc.input)
		if !slices.Equal(nicks, tc.nicks) {
			t.Errorf("%q: expected nicks %v, got %v", tc.input, tc.nicks, nicks)
		}
		if channels == nil {
			// nil means "every channel" to the caller
			t.Errorf("%q: channels must not be nil", tc.input)
		}
		assertEqual(len(channels), len(tc.channels))
		for _, channel := range tc.channels {
			if !channels.Has(channel) {
				t.Errorf("%q: missing channel %s", tc.input, channel)
			}
		}
	}
}

func TestZncParsePlaybackTargetsLimit(t *testing.T) {
	var names []string
	for i := range maxDMTargetsForAutoplay + 10 {
		// repeating each nickname must not use up the limit
		nick := fmt.Sprintf("nick%d", i)
		names = append(names, nick, nick)
	}
	// channels do not count towards the limit on nicknames
	names = append(names, "#ergo")

	channels, nicks := zncParsePlaybackTargets(strings.Join(names, ","))
	assertEqual(len(nicks), maxDMTargetsForAutoplay)
	assertEqual(nicks[0], "nick0")
	assertEqual(nicks[len(nicks)-1], fmt.Sprintf("nick%d", maxDMTargetsForAutoplay-1))
	assertEqual(channels, utils.HashSet[string]{"#ergo": {}})
}

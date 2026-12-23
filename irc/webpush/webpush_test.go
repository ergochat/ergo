package webpush

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ergochat/irc-go/ircmsg"

	"github.com/ergochat/ergo/irc/utils"
)

func TestBuildPushLine(t *testing.T) {
	now := "2025-01-12T00:55:44.403Z"
	readTimestamp := "timestamp=2025-01-12T00:07:57.972Z"

	markreadPushMessage := ircmsg.MakeMessage(nil, "ergo.test", "MARKREAD", "#ergo", readTimestamp)
	markreadPushMessage.SetTag("time", now)

	line, err := MakePushLine(markreadPushMessage)
	if err != nil {
		t.Fatal(err)
	}
	if string(line) != "@time=2025-01-12T00:55:44.403Z :ergo.test MARKREAD #ergo timestamp=2025-01-12T00:07:57.972Z" {
		t.Errorf("got wrong line output: %s", line)
	}
}

func TestMakePushMessage(t *testing.T) {
	now, err := time.Parse(utils.IRCv3TimestampFormat, "2025-01-12T01:05:04.422Z")
	if err != nil {
		panic(err)
	}

	lineBytes, err := MakePushMessage("PRIVMSG", "shivaram!~u@kca7nfgniet7q.irc", "shivaram", "#redacted",
		utils.SplitMessage{
			Message: "[redacted message contents]",
			Msgid:   "t8st5bb4b9qhed3zs3pwspinca",
			Time:    now,
		},
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	line := string(lineBytes)
	parsed, err := ircmsg.ParseLineStrict(line, false, 512)
	if err != nil {
		t.Fatal(err)
	}
	if ok, account := parsed.GetTag("account"); !ok || account != "shivaram" {
		t.Fatalf("bad account tag %s", account)
	}
	if ok, timestamp := parsed.GetTag("time"); !ok || timestamp != "2025-01-12T01:05:04.422Z" {
		t.Fatal("bad time")
	}
	idx := strings.IndexByte(line, ' ')
	if line[idx+1:] != ":shivaram!~u@kca7nfgniet7q.irc PRIVMSG #redacted :[redacted message contents]" {
		t.Fatal("bad line")
	}
}

func assertEqual(supplied, expected interface{}) {
	if !reflect.DeepEqual(supplied, expected) {
		panic(fmt.Sprintf("expected %v but got %v", expected, supplied))
	}
}

func TestMakePushMessageTags(t *testing.T) {
	nowStr := "2025-01-12T01:05:04.422Z"
	now, err := time.Parse(utils.IRCv3TimestampFormat, nowStr)
	if err != nil {
		t.Fatal(err)
	}

	msg := utils.SplitMessage{
		// Message is left empty for TAGMSG
		Msgid: "t8st5bb4b9qhed3zs3pwspinca",
		Time:  now,
	}

	clientOnlyTags := map[string]string{
		"+reply":                 "nc2bajuahvm8athuuzer4h8p4w",
		"+ergo.chat/whitelisted": "",
		"+ergo.chat/ignored":     "ignoreme",
	}

	customTagWhitelist := []string{"+ergo.chat/whitelisted"}
	source := "shivaram!~u!kca7nfgniet7q.irc"
	pushMsgBytes, err := MakePushMessage("TAGMSG", source, "shivaram", "vivi_", msg, clientOnlyTags, customTagWhitelist)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := ircmsg.ParseLineStrict(string(pushMsgBytes), true, 512)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(parsed.Source, source)
	assertEqual(parsed.Command, "TAGMSG")
	assertEqual(parsed.Params, []string{"vivi_"})
	_, timeTag := parsed.GetTag("time")
	assertEqual(timeTag, nowStr)
	_, accountTag := parsed.GetTag("account")
	assertEqual(accountTag, "shivaram")
	found, _ := parsed.GetTag("+reply")
	assertEqual(found, true)
	found, _ = parsed.GetTag("+ergo.chat/whitelisted")
	assertEqual(found, true)
	found, _ = parsed.GetTag("+ergo.chat/ignored")
	assertEqual(found, false)
}

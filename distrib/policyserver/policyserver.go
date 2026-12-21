package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

/*
This is a skeleton example implementation of a policy server. See
docs/POLICY.md for more information. If you are adapting this code:

* Do not reproduce the debugging prints that dump full request inputs
  and outputs; consider the privacy implications of what data gets logged
* Consider backwards and forwards compatibility implications with the
  request and response schemas; in particular, requests that are not
  understood should be accepted, not rejected
*/

var (
	portFlag = flag.Uint("port", 0, "Port to listen on")
	sockFlag = flag.String("sock", "", "Unix domain socket to listen on")
)

/* begin API definitions copied from Ergo source */

type PolicyOutcome uint

const (
	PolicyOutcomeOK      PolicyOutcome = 0
	PolicyOutcomeReject                = 1
	PolicyOutcomeDLine                 = 2
	PolicyOutcomeSuspend               = 3
)

// MessagePair is an individual line from a draft/multiline batch
type MessagePair struct {
	// Message is the text payload of the line, which may be empty (for a blank line)
	Message string `json:"message"`
	// Concat is whether the message should be relayed with the multiline-concat tag;
	// clients MUST NOT send blank lines with the multiline-concat tag
	Concat bool `json:"concat"`
}

// PolicyRecord is the input to the policy server, representing an individual
// message or action to be assessed. See docs/POLICY.md
// for API details.
type PolicyRecord struct {
	IP             string            `json:"ip"`
	AccountName    string            `json:"accountName,omitempty"`
	ClientOnlyTags map[string]string `json:"client_only_tags,omitempty"`
	Nick           string            `json:"nick"`
	Command        string            `json:"command"`
	Target         string            `json:"target"`
	Message        string            `json:"message"`
	SplitMessage   []MessagePair     `json:"split_message,omitempty"`
}

// PolicyResult is the output from the policy server, representing a decision
// about the input.
type PolicyResult struct {
	Outcome PolicyOutcome  `json:"outcome"`
	Reason  string         `json:"reason,omitempty"` // public reason that can be shown to the offender
	DLine   *PolicyDLine   `json:"dline,omitempty"`
	Suspend *PolicySuspend `json:"suspend,omitempty"`
}

type PolicyDLine struct {
	Target      string `json:"target"`       // IP or CIDR
	Duration    uint   `json:"duration"`     // duration in seconds, 0 for indefinite
	RequireSASL bool   `json:"require_sasl"` // soft ban where SASL exempts
	Reason      string `json:"reason"`       // internal reason for the DLINE record
}

type PolicySuspend struct {
	AccountName string `json:"accountName"`
	Duration    uint   `json:"duration"`
	Reason      string `json:"reason"`
}

/* end API definitions copied from Ergo source */

type handler struct{}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log.Printf("Received %s on %s", r.Method, r.URL.String())
	switch r.URL.Path {
	case "/policy":
		h.handlePolicy(w, r)
	case "/fail":
		w.WriteHeader(http.StatusInternalServerError)
	case "/invalid":
		// invalid JSON for testing
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("*"))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (h handler) handlePolicy(w http.ResponseWriter, r *http.Request) {
	var err error
	defer func() {
		if err != nil {
			log.Printf("Returning 500 due to %v", err)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	log.Printf("Received body %s\n", body)
	var input PolicyRecord
	err = json.Unmarshal(body, &input)
	if err != nil {
		return
	}
	output := computeOutput(input)

	body, _ = json.Marshal(output)
	w.WriteHeader(http.StatusOK)
	log.Printf("Sending body %s\n", body)
	w.Write(body)
}

func computeOutput(input PolicyRecord) (output PolicyResult) {
	switch input.Command {
	case "PRIVMSG", "NOTICE", "QUIT", "PART":
		if strings.Contains(input.Message, "blockme") {
			output.Outcome = PolicyOutcomeReject
		} else if strings.Contains(input.Message, "dlineme") {
			output.Outcome = PolicyOutcomeDLine
			output.DLine = new(PolicyDLine)
			output.DLine.Target = input.IP
			output.DLine.Duration = 300
		} else if strings.Contains(input.Message, "suspendme") && input.AccountName != "" {
			output.Outcome = PolicyOutcomeSuspend
			output.Suspend = new(PolicySuspend)
			output.Suspend.AccountName = input.AccountName
		} else {
			output.Outcome = PolicyOutcomeOK
		}
	case "TAGMSG":
		if _, ok := input.ClientOnlyTags["+ergo.chat/blockme"]; ok {
			output.Outcome = PolicyOutcomeReject
		}
	case "NICK":
		if strings.Contains(input.Target, "badword") {
			output.Outcome = PolicyOutcomeReject
		}
	default:
		// default outcome is PolicyOutcomeOK
	}
	return
}

func main() {
	flag.Parse()

	var family, addr string
	if *portFlag != 0 {
		family, addr = "tcp", fmt.Sprintf("127.0.0.1:%d", *portFlag)
	} else if *sockFlag != "" {
		family, addr = "unix", *sockFlag
		os.Remove(addr)
	} else {
		panic("must specify either port or socket path")
	}
	listener, err := net.Listen(family, addr)
	if err != nil {
		panic(err)
	}

	log.Printf("listening on %s : %s\n", family, addr)

	// enable HTTP/2 over plaintext:
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)

	server := &http.Server{
		Handler:        handler{},
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 16384,
		Protocols:      protocols,
	}
	if err := server.Serve(listener); err != nil {
		panic(err)
	}
}

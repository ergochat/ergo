package irc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/ergochat/ergo/irc/flatip"
	"github.com/ergochat/ergo/irc/utils"
)

type PolicyOutcome uint

// these are part of the API and must not be changed
const (
	PolicyOutcomeOK      PolicyOutcome = 0
	PolicyOutcomeReject  PolicyOutcome = 1
	PolicyOutcomeDLine   PolicyOutcome = 2
	PolicyOutcomeSuspend PolicyOutcome = 3
)

// PolicyRecord is the input to the policy server, representing an individual
// message or action to be assessed. See docs/POLICY.md
// for API details.
type PolicyRecord struct {
	IP             string              `json:"ip"`
	AccountName    string              `json:"accountName,omitempty"`
	ClientOnlyTags map[string]string   `json:"clientOnlyTags,omitempty"`
	Nick           string              `json:"nick"`
	Command        string              `json:"command"`
	Target         string              `json:"target"`
	Message        string              `json:"message"`
	SplitMessage   []utils.MessagePair `json:"splitMessage,omitempty"`
	// possibly msgid in future?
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
	Target      string `json:"target"`      // IP or CIDR
	Duration    uint   `json:"duration"`    // duration in seconds, 0 for indefinite
	RequireSASL bool   `json:"requireSASL"` // soft ban where SASL exempts
	Reason      string `json:"reason"`      // internal reason for the DLINE record
}

type PolicySuspend struct {
	AccountName string `json:"accountName"`
	Duration    uint   `json:"duration"`
	Reason      string `json:"reason"`
}

func accountNameForPolicy(accountName string) string {
	if accountName == "*" {
		// this is the empty value used internally since it's safe to send
		// as a non-final parameter. normalize to "" for sending to the policy
		// server:
		accountName = ""
	}
	return accountName
}

func buildPolicyHTTPClient(socket string) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// we only have one host, allocate the whole pool to that host
	transport.MaxIdleConnsPerHost = transport.MaxIdleConns

	if socket != "" {
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}
	}

	return &http.Client{
		Transport: transport,
	}
}

func (server *Server) checkAndApplyPolicyServer(config *Config, record PolicyRecord, rb *ResponseBuffer, blockedNumeric string) (ok bool) {
	if !config.PolicyServer.Enabled {
		return true // redundant final check
	}

	ctx, cancel := context.WithTimeout(context.Background(), config.PolicyServer.Timeout)
	defer cancel()

	j, err := json.Marshal(&record)
	if err != nil {
		server.logger.Error("internal", "failed to marshal PolicyRecord", err.Error())
		return true
	}

	req, err := http.NewRequestWithContext(ctx, "POST", config.PolicyServer.URL, bytes.NewReader(j))
	if err != nil {
		server.logPolicyError("policy server request invalid", err.Error())
		return true
	}
	req.Header = config.PolicyServer.header

	response, err := config.PolicyServer.httpClient.Do(req)
	if err != nil {
		server.logPolicyError("policy server request failed", err.Error())
		return true
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		server.logPolicyError("policy server request failed with code", strconv.Itoa(response.StatusCode))
		return true
	}

	j, err = io.ReadAll(response.Body)
	if err != nil {
		server.logPolicyError("policy server request failed", err.Error())
		return true
	}

	var result PolicyResult
	if err := json.Unmarshal(j, &result); err != nil {
		server.logPolicyError("policy server returned invalid JSON", err.Error())
		return true
	}

	server.logger.Debug("policy", "successful response from policy server", config.PolicyServer.URL, strconv.Itoa(int(result.Outcome)))

	switch result.Outcome {
	case PolicyOutcomeOK:
		return true
	case PolicyOutcomeReject:
		server.sendPolicyRejection(config, rb, record, blockedNumeric, result.Reason)
		return false
	case PolicyOutcomeDLine:
		server.applyDlineFromPolicy(rb, result)
		return false
	case PolicyOutcomeSuspend:
		server.applySuspensionFromPolicy(rb, result)
		return false
	default:
		return true
	}
}

func (server *Server) applyDlineFromPolicy(rb *ResponseBuffer, result PolicyResult) {
	if result.DLine == nil || rb == nil {
		server.logPolicyError("invalid PolicyResult: PolicyOutcomeDLine but no *DLine")
		return
	}
	hostNet, err := utils.NormalizedNetFromString(result.DLine.Target)
	if err != nil {
		server.logPolicyError("policy server returned invalid IP", result.DLine.Target, err.Error())
		return
	}
	// no special need to validate since DLINE is never enforced against loopback
	duration := time.Second * time.Duration(result.DLine.Duration)
	err = server.dlines.AddNetwork(flatip.FromNetIPNet(hostNet), duration, result.DLine.RequireSASL, result.Reason, result.DLine.Reason, "*policy")
	if err != nil {
		// this is an internal error localized to Ergo, log unconditionally
		server.logger.Error("internal", "failed to add dline", result.DLine.Target, err.Error())
		return
	}
	server.logger.Info("policy", "applied d-line from policy server", hostNet.String(), "duration", duration.String(), "require-sasl", strconv.FormatBool(result.DLine.RequireSASL))
	// send them anything buffered up to this point, since we're probably about to kill them:
	rb.Flush(false)
	server.performDLineKill(hostNet, "*", "*policy", result.Reason, nil)
	// DLINE ANDKILL does not see unregistered clients, kill the originating client here if necessary
	if !rb.session.client.registered && hostNet.Contains(rb.session.IP()) {
		client := rb.session.client
		client.Quit(fmt.Sprintf(client.t("You have been banned from this server (%s)"), result.Reason), nil, nil)
		client.destroy(nil)
	}
}

func (server *Server) applySuspensionFromPolicy(rb *ResponseBuffer, result PolicyResult) {
	if result.Suspend == nil {
		server.logPolicyError("invalid PolicyResult: PolicyOutcomeSuspend but no *Suspend")
		return
	}
	duration := time.Second * time.Duration(result.Suspend.Duration)
	err := server.accounts.Suspend(result.Suspend.AccountName, duration, "*policy", result.Reason)
	if err != nil {
		server.logger.Error("internal", "failed to add suspension", result.Suspend.AccountName, err.Error())
	} else {
		server.logger.Info("policy", "applied suspend from policy server", result.Suspend.AccountName, "duration", duration.String())
	}
}

func (server *Server) logPolicyError(args ...string) {
	if server.policyLogLimiter.Allow() {
		server.logger.Error("policy", args...)
	}
}

func (server *Server) sendPolicyRejection(config *Config, rb *ResponseBuffer, record PolicyRecord, blockedNumeric, reason string) {
	if blockedNumeric == "" || rb == nil {
		return
	}
	if reason == "" {
		reason = rb.session.client.t(`Message rejected by automoderation`)
	}
	target := record.Target
	rb.Add(nil, server.name, blockedNumeric, rb.session.client.Nick(), utils.SafeErrorParam(target), reason)
}

// helpers for conducting policy checks

// denied PRIVMSG/NOTICE/TAGMSG are fully rejected
func checkPolicyServerMessage(config *Config, details *ClientDetails, clientOnlyTags map[string]string, command, target string, message *utils.SplitMessage, blockedNumeric string, rb *ResponseBuffer) (ok bool) {
	if !config.PolicyServer.Enabled {
		return true
	}
	ok = rb.session.client.server.checkAndApplyPolicyServer(
		config,
		PolicyRecord{
			IP:             rb.session.IP().String(),
			AccountName:    accountNameForPolicy(details.accountName),
			ClientOnlyTags: clientOnlyTags,
			Nick:           details.nick,
			Command:        command,
			Target:         target,
			Message:        message.Message,
			SplitMessage:   message.Split,
		},
		rb,
		blockedNumeric,
	)
	// refresh the message time since policy check introduces a macroscopic delay
	message.Time = time.Now().UTC()
	return ok
}

// denied NICK is fully rejected with ERR_ERRONEUSNICKNAME
func checkPolicyServerNickChange(config *Config, newNick string, rb *ResponseBuffer) (ok bool) {
	if !config.PolicyServer.Enabled {
		return true
	}
	currentNick := rb.session.client.Nick()
	if currentNick == "*" {
		currentNick = ""
	}
	return rb.session.client.server.checkAndApplyPolicyServer(
		config,
		PolicyRecord{
			IP:          rb.session.IP().String(),
			AccountName: accountNameForPolicy(rb.session.client.AccountName()),
			Nick:        currentNick,
			Command:     "NICK",
			Target:      newNick,
		},
		rb,
		ERR_ERRONEUSNICKNAME,
	)
}

// QUIT goes through but the message gets redacted
func checkPolicyServerQuitMessage(config *Config, rb *ResponseBuffer, message string) (ok bool) {
	if !config.PolicyServer.Enabled {
		return true
	}
	if message == "" {
		return true
	}
	return rb.session.client.server.checkAndApplyPolicyServer(
		config,
		PolicyRecord{
			IP:          rb.session.IP().String(),
			AccountName: accountNameForPolicy(rb.session.client.AccountName()),
			Nick:        rb.session.client.Nick(),
			Command:     "QUIT",
			Target:      "",
			Message:     message,
		},
		rb,
		"",
	)
}

// PART goes through but the message is redacted
func checkPolicyServerPartMessage(config *Config, chname string, rb *ResponseBuffer, details *ClientDetails, message string) (ok bool) {
	if !config.PolicyServer.Enabled {
		return true
	}
	if message == "" {
		return true
	}
	return rb.session.client.server.checkAndApplyPolicyServer(
		config,
		PolicyRecord{
			IP:          rb.session.IP().String(),
			AccountName: accountNameForPolicy(details.accountName),
			Nick:        details.nick,
			Command:     "PART",
			Target:      chname,
			Message:     message,
		},
		rb,
		"",
	)
}

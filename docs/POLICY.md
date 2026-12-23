         __ __  ______ ___  ______ ___ 
      __/ // /_/ ____/ __ \/ ____/ __ \
     /_  // __/ __/ / /_/ / / __/ / / /
    /_  // __/ /___/ _, _/ /_/ / /_/ / 
     /_//_/ /_____/_/ |_|\____/\____/  

  Ergo IRCd Policy Server API Documentation
           https://ergo.chat/

_Copyright © Daniel Oaks <daniel@danieloaks.net>, Shivaram Lingamneni <slingamn@cs.stanford.edu>_


--------------------------------------------------------------------------------------------

Ergo has an experimental API to support "policy servers", inspired by similar functionality in
[Matrix](https://github.com/matrix-org/matrix-spec-proposals/blob/e0a9359671ada422a37fd73515dd3c76800e80cf/proposals/4284-policy-servers.md)
and [rspamd](https://docs.rspamd.com/developers/protocol/). This allows deployments to implement
flexible automoderation logic in a separate process, which Ergo queries in real time over HTTP
in order to make moderation decisions about individual messages or actions.

A policy server is an HTTP/1.1 server, with optional HTTP/2 support, exposing an endpoint
that accepts `POST` requests. These requests may optionally be authenticated by bearer token
(the `Authorization: Bearer` header). Policy servers may be exposed as plain HTTP or HTTPS;
operators should ensure that if plain HTTP is used, the transport is secure against interception
and modification (such as loopback TCP, Unix domain socket, or a secure internal network).
See the `policy-server` section of `default.yaml` for instructions on how to configure
Ergo to connect to your policy server.

IRC operators should carefully consider the security and privacy implications
of any policy server deployment, including whether it might expose or log
PII or message data in violation of the server's privacy policy.

## Request schema

The endpoint accepts a JSON `POST` body with the following fields, representing
an individual message about which the policy server must make a decision:

* `ip`: string representation of the client's IP.
* `accountName`, optional, unfolded account name if the client is logged in.
* `clientOnlyTags`, optional, map of strings representing client-only tags included with the message. Tags without values are normalized to a value of `""` as per the `message-tags` specification.
* `nick`, the client's current nickname (possibly empty for certain pre-registration commands)
* `command`, the IRC command/verb of the message being evaluated; the possible values are described below.
* `target`, the recipient or subject of the event (possibly empty for certain commands).
* `message`, the message or human-readable payload of the event (possibly empty for certain commands).
* `splitMessage`, optional, in the case of a multiline message, an array of individual lines in the message. Each line is an object:
   * `message`, the text of the line.
   * `concat`, bool, whether the concat tag is present.

This format may be extended in future (open a feature request if you think additional fields would be useful).

Currently Ergo emits policy checks for the following commands:

* `PRIVMSG` and `NOTICE`: the `target` parameter is the unfolded name of the recipient (which can be a channel or a nickname), `message` is populated for ordinary messages, and `splitMessage` is populated for multiline messages. `clientOnlyTags` is populated as applicable.
* `TAGMSG`: `target` is the unfolded name of the recipient, `message` is empty, and `clientOnlyTags` contains the relevant tags.
* `PART`: `target` is the channel, `message` is the part message
* `QUIT`: `target` is empty, `message` is the quit message
* `NICK`: `target` is the nickname requested by the client, `message` is empty

Ergo MAY emit checks for other commands in future, including pseudo-commands that don't correspond to real IRC client-to-server commands. Policy servers MUST validate the command name and handle unknown names, e.g. by returning an allow response for any unknown command.

## Response schema

The endpoint returns a JSON body with the following fields:

* `outcome`: integer enum representing the outcome of the check:
  * `0`: OK/accepted
  * `1`: rejected, but with no additional penalty
  * `2`: rejected, with an additional recommendation to ban (D-Line) an IP or CIDR
  * `3`: rejected, with an additional recommendation to suspend an account
* `reason`: optional, a human-readable reason for the rejection that can be shown to the user (i.e. it should not reveal sensitive data or implementation details)
* `dline`: optional, an object describing the D-Line Ergo should apply:
  * `target`: string representation of the IP or CIDR to ban
  * `duration`: integer, duration of the ban in seconds (0 means indefinite)
  * `requireSASL`: bool, when true indicates a soft ban that doesn't apply to users authenticating with SASL
  * `reason:` optional, a reason for the ban reviewable by operators and not shown to the client
* `suspend`: optional, an object describing the account suspension Ergo should apply:
  * `accountName`: the account name to suspend
  * `duration`: integer, duration of the ban in seconds (0 means indefinite)
  * `reason:` optional, a reason for the ban reviewable by operators and not shown to the client (currently ignored)

Old versions of Ergo should be gracefully forwards-compatible with extensions of this schema,
with conservative handling of fields and values they do not understand.

## Example

See [`distrib/policyserver`](https://github.com/ergochat/ergo/tree/stable/distrib/policyserver) in the source repository for an example skeleton implementation of a policy server in Go.

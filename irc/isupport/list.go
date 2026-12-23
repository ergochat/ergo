// Copyright (c) 2016 Daniel Oaks <daniel@danieloaks.net>
// released under the MIT license

package isupport

import (
	"fmt"
	"slices"
	"strings"
)

const (
	maxPayloadLength = 380

	/* Modern: "As the maximum number of message parameters to any reply is 15,
	the maximum number of RPL_ISUPPORT tokens that can be advertised is 13."
	<nickname> [up to 13 parameters] <human-readable trailing>
	*/
	maxParameters = 13
)

// List holds a list of ISUPPORT tokens
type List struct {
	Tokens      map[string]string
	CachedReply [][]string
}

// NewList returns a new List
func NewList() *List {
	var il List
	il.Initialize()
	return &il
}

func (il *List) Initialize() {
	il.Tokens = make(map[string]string)
	il.CachedReply = make([][]string, 0)
}

// Add adds an RPL_ISUPPORT token to our internal list
func (il *List) Add(name string, value string) {
	il.Tokens[name] = value
}

// AddNoValue adds an RPL_ISUPPORT token that does not have a value
func (il *List) AddNoValue(name string) {
	il.Tokens[name] = ""
}

// AddEscaped adds an RPL_ISUPPORT token to our internal list, escaping any
// characters in its value that cannot appear literally in a 005 reply.
func (il *List) AddEscaped(name string, value string) error {
	if !isValidTokenName(name) {
		return fmt.Errorf("bad isupport token name: `%s`", name)
	}
	escapedValue, err := escapeValue(value)
	if err != nil {
		return fmt.Errorf("bad isupport value: %w", err)
	}
	il.Tokens[name] = escapedValue
	return nil
}

// Contains returns whether the list already contains a token
func (il *List) Contains(name string) bool {
	_, ok := il.Tokens[name]
	return ok
}

func isValidTokenName(name string) bool {
	if len(name) == 0 || name[0] == ':' || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= ' ' || c >= 0x7F || c == '=' {
			return false
		}
	}
	return true
}

// escapeValue escapes a value according to the Modern IRC client protocol:
// spaces, backslashes, and equals signs become \x20, \x5C, and \x3D. The
// remaining characters must be printable ASCII.
func escapeValue(value string) (string, error) {
	var buf strings.Builder
	buf.Grow(len(value))
	for i := 0; i < len(value); i++ {
		switch c := value[i]; c {
		case ' ':
			buf.WriteString(`\x20`)
		case '\\':
			buf.WriteString(`\x5C`)
		case '=':
			buf.WriteString(`\x3D`)
		default:
			if c < '!' || c > '~' {
				return "", fmt.Errorf("contains a non-ASCII or control character")
			}
			buf.WriteByte(c)
		}
	}
	return buf.String(), nil
}

// getTokenString gets the appropriate string for a token+value.
func getTokenString(name string, value string) string {
	if len(value) == 0 {
		return name
	}

	return fmt.Sprintf("%s=%s", name, value)
}

// GetDifference returns the difference between two token lists.
func (il *List) GetDifference(newil *List) [][]string {
	var outTokens []string

	// append removed tokens
	for name := range il.Tokens {
		_, exists := newil.Tokens[name]
		if exists {
			continue
		}

		token := fmt.Sprintf("-%s", name)

		outTokens = append(outTokens, token)
	}

	// append added tokens
	for name, value := range newil.Tokens {
		newval, exists := il.Tokens[name]
		if exists && value == newval {
			continue
		}

		token := getTokenString(name, value)

		outTokens = append(outTokens, token)
	}

	slices.Sort(outTokens)

	// create output list
	replies := make([][]string, 0)
	var length int     // Length of the current cache
	var cache []string // Token list cache

	for _, token := range outTokens {
		if len(token)+length <= maxPayloadLength {
			// account for the space separating tokens
			if len(cache) > 0 {
				length++
			}
			cache = append(cache, token)
			length += len(token)
		}

		if len(cache) == maxParameters || len(token)+length >= maxPayloadLength {
			replies = append(replies, cache)
			cache = make([]string, 0)
			length = 0
		}
	}

	if len(cache) > 0 {
		replies = append(replies, cache)
	}

	return replies
}

func validateToken(token string) error {
	if len(token) == 0 || token[0] == ':' || strings.Contains(token, " ") {
		return fmt.Errorf("bad isupport token (cannot be sent as IRC parameter): `%s`", token)
	}

	for i := 0; i < len(token); i++ {
		if token[i] < '!' || token[i] > '~' {
			return fmt.Errorf("bad isupport token (contains non-ASCII or control character): `%s`", token)
		}
	}

	// technically a token can be maxPayloadLength if it occurs alone,
	// but fail it just to be safe
	if len(token) >= maxPayloadLength {
		return fmt.Errorf("bad isupport token (too long): `%s`", token)
	}

	return nil
}

// RegenerateCachedReply regenerates the cached RPL_ISUPPORT reply
func (il *List) RegenerateCachedReply() (err error) {
	var tokens []string
	for name, value := range il.Tokens {
		token := getTokenString(name, value)
		if tokenErr := validateToken(token); tokenErr == nil {
			tokens = append(tokens, token)
		} else {
			err = tokenErr
		}
	}
	// make sure we get a sorted list of tokens, needed for tests and looks nice
	slices.Sort(tokens)

	var cache []string // Tokens in current line
	var length int     // Length of the current line

	for _, token := range tokens {
		// account for the space separating tokens
		if len(cache) == maxParameters || (len(token)+1)+length > maxPayloadLength {
			il.CachedReply = append(il.CachedReply, cache)
			cache = nil
			length = 0
		}

		if len(cache) > 0 {
			length++
		}
		length += len(token)
		cache = append(cache, token)
	}

	if len(cache) > 0 {
		il.CachedReply = append(il.CachedReply, cache)
	}

	return
}

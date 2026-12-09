package store

import (
	"errors"
	"fmt"

	"github.com/mjl-/mox/config"
)

// ErrSystemAccount is returned for a sign-in to a system account: one used by
// software, whose password must not open it. It wraps ErrLoginDisabled, so code
// that already refuses disabled accounts refuses system accounts too.
var ErrSystemAccount = errors.New("system mailbox")

// LoginRefused returns why a sign-in with a password, SCRAM, CRAM-MD5 or TLS
// client certificate to an account is refused, or nil. Every place that checks
// credentials calls it after the check, so a refusal never tells someone without
// the password that the account exists. LoginDisabled is checked first: it also
// blocks send keys, which System doesn't.
func LoginRefused(conf config.Account) error {
	if conf.LoginDisabled != "" {
		return fmt.Errorf("%w: %s", ErrLoginDisabled, conf.LoginDisabled)
	}
	if conf.System {
		return fmt.Errorf("%w: %w", ErrLoginDisabled, ErrSystemAccount)
	}
	return nil
}

// LoginRefusedResult is the login attempt result for an error from LoginRefused.
func LoginRefusedResult(err error) AuthResult {
	if errors.Is(err, ErrSystemAccount) {
		return AuthSystemAccount
	} else if errors.Is(err, ErrFactorRequired) {
		return AuthFactorRequired
	}
	return AuthLoginDisabled
}

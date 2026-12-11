package store

import (
	"errors"
	"testing"

	"github.com/mjl-/mox/config"
)

func TestLoginRefused(t *testing.T) {
	if err := LoginRefused(config.Account{}); err != nil {
		t.Fatalf("plain account refused: %v", err)
	}

	err := LoginRefused(config.Account{System: true})
	if !errors.Is(err, ErrSystemAccount) || !errors.Is(err, ErrLoginDisabled) {
		t.Fatalf("system account: got %v, want ErrSystemAccount wrapping ErrLoginDisabled", err)
	}
	if r := LoginRefusedResult(err); r != AuthSystemAccount {
		t.Fatalf("system account result %q, want %q", r, AuthSystemAccount)
	}

	// LoginDisabled wins: it also blocks send keys, System doesn't.
	err = LoginRefused(config.Account{System: true, LoginDisabled: "moving"})
	if errors.Is(err, ErrSystemAccount) || !errors.Is(err, ErrLoginDisabled) {
		t.Fatalf("disabled system account: got %v, want ErrLoginDisabled only", err)
	}
	if r := LoginRefusedResult(err); r != AuthLoginDisabled {
		t.Fatalf("disabled account result %q, want %q", r, AuthLoginDisabled)
	}
}

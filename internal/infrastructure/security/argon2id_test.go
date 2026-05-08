package security

import (
	"errors"
	"testing"
)

func TestArgon2IDHasher(t *testing.T) {
	hasher := Argon2IDHasher{}
	hash, err := hasher.Hash("secret")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if !hasher.Compare(hash, "secret") {
		t.Fatal("expected password to match")
	}
	if hasher.Compare(hash, "other") {
		t.Fatal("expected password mismatch")
	}
	if hasher.Compare("invalid", "secret") {
		t.Fatal("expected invalid hash comparison to fail")
	}
	if hasher.Compare("$argon2id$v=19$m=65536,t=1,p=4$*$invalid", "secret") {
		t.Fatal("expected invalid encoded hash comparison to fail")
	}
	if hasher.Compare("$argon2id$v=19$m=65536,t=1,p=4$c2FsdA$*", "secret") {
		t.Fatal("expected invalid hash payload comparison to fail")
	}
}

func TestArgon2IDHasherHashError(t *testing.T) {
	originalReader := argonRandomReader
	argonRandomReader = failingReader{}
	defer func() {
		argonRandomReader = originalReader
	}()

	if _, err := (Argon2IDHasher{}).Hash("secret"); err == nil {
		t.Fatal("expected hash error")
	}
}

type failingReader struct{}

func (failingReader) Read(_ []byte) (int, error) {
	return 0, errors.New("boom")
}

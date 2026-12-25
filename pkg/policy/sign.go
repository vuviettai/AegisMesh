package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// Signer holds an Ed25519 key (ADR-009: Vault transit/KMS in production;
// a file key is the Lite/dev implementation of the same interface).
type Signer struct {
	priv  ed25519.PrivateKey
	KeyID string
}

func KeyIDOf(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:6])
}

// LoadOrCreateSigner reads a base64 seed file or creates one (0600).
func LoadOrCreateSigner(path string) (*Signer, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(seed)), 0o600); err != nil {
			return nil, err
		}
		b = []byte(base64.StdEncoding.EncodeToString(seed))
	} else if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(string(trim(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("bad signing key file %s", path)
	}
	return NewSigner(seed), nil
}

func NewSigner(seed []byte) *Signer {
	priv := ed25519.NewKeyFromSeed(seed)
	return &Signer{priv: priv, KeyID: KeyIDOf(priv.Public().(ed25519.PublicKey))}
}

func (s *Signer) Public() ed25519.PublicKey { return s.priv.Public().(ed25519.PublicKey) }

func (s *Signer) PublicB64() string { return base64.StdEncoding.EncodeToString(s.Public()) }

func (s *Signer) Sign(msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, msg))
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}

// SignSnapshot signs the canonical JSON of the body. encoding/json sorts map
// keys, so the encoding is deterministic.
func SignSnapshot(s *Signer, body SnapshotBody) (Snapshot, error) {
	msg, err := json.Marshal(body)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Body: body, KeyID: s.KeyID, Signature: s.Sign(msg)}, nil
}

// Verifier accepts several public keys (key rotation, §18).
type Verifier struct {
	keys map[string]ed25519.PublicKey
}

func NewVerifier(pubsB64 ...string) (*Verifier, error) {
	v := &Verifier{keys: map[string]ed25519.PublicKey{}}
	for _, p := range pubsB64 {
		if p == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("bad public key")
		}
		pk := ed25519.PublicKey(b)
		v.keys[KeyIDOf(pk)] = pk
	}
	if len(v.keys) == 0 {
		return nil, fmt.Errorf("no trusted keys")
	}
	return v, nil
}

func (v *Verifier) Verify(keyID string, msg []byte, sigB64 string) error {
	pk, ok := v.keys[keyID]
	if !ok {
		return fmt.Errorf("untrusted key id %s", keyID)
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || !ed25519.Verify(pk, msg, sig) {
		return fmt.Errorf("bad signature")
	}
	return nil
}

// VerifySnapshot checks signature and expiry.
func (v *Verifier) VerifySnapshot(s Snapshot, now time.Time) error {
	msg, err := json.Marshal(s.Body)
	if err != nil {
		return err
	}
	if err := v.Verify(s.KeyID, msg, s.Signature); err != nil {
		return err
	}
	if !s.Body.ExpiresAt.IsZero() && now.After(s.Body.ExpiresAt) {
		return fmt.Errorf("snapshot %s expired at %s", s.Body.Version, s.Body.ExpiresAt)
	}
	return nil
}

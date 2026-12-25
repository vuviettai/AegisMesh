// Package deception implements honeytokens, canary credentials, hidden
// links, the deterministic labyrinth and the bounded tarpit (§6).
// Nothing here calls an LLM or the network; all content is synthetic.
package deception

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"regexp"
	"strings"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Canary mints and recognizes canary credentials statelessly: a token embeds
// a 4-byte id and a 6-byte HMAC, so any gateway holding the canary secret can
// verify a token without a lookup. The id is derived from (entity, honeytoken)
// so the control plane can map a reuse back to the session that received it.
type Canary struct {
	secret []byte
}

func NewCanary(secret string) *Canary { return &Canary{secret: []byte(secret)} }

func (c *Canary) mac(kind string, id uint32) []byte {
	h := hmac.New(sha256.New, c.secret)
	h.Write([]byte(kind))
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], id)
	h.Write(b[:])
	return h.Sum(nil)[:6]
}

// IDFor derives the canary id for an entity and honeytoken.
func (c *Canary) IDFor(entity, honeytokenID string) uint32 {
	h := hmac.New(sha256.New, c.secret)
	h.Write([]byte("id|" + entity + "|" + honeytokenID))
	return binary.BigEndian.Uint32(h.Sum(nil)[:4])
}

func (c *Canary) payload(kind string, id uint32) string {
	var b [10]byte
	binary.BigEndian.PutUint32(b[:4], id)
	copy(b[4:], c.mac(kind, id))
	return b32.EncodeToString(b[:]) // 16 chars A-Z2-7
}

// Token kinds and their disguise.
func (c *Canary) AWSKeyID(id uint32) string { return "AKIA" + c.payload("aws", id) }
func (c *Canary) Password(id uint32) string {
	return "Pg" + strings.ToLower(c.payload("pw", id)) + "!9"
}
func (c *Canary) APIToken(id uint32) string {
	return "sk_live_" + strings.ToLower(c.payload("api", id))
}
func (c *Canary) JWTSecret(id uint32) string { return "jws_" + c.payload("jwt", id) }

var candidates = []struct {
	kind string
	re   *regexp.Regexp
	norm func(string) string
}{
	{"aws", regexp.MustCompile(`AKIA([A-Z2-7]{16})`), func(s string) string { return s }},
	{"pw", regexp.MustCompile(`Pg([a-z2-7]{16})!9`), strings.ToUpper},
	{"api", regexp.MustCompile(`sk_live_([a-z2-7]{16})`), strings.ToUpper},
	{"jwt", regexp.MustCompile(`jws_([A-Z2-7]{16})`), func(s string) string { return s }},
}

// Find scans s for canary tokens with a valid MAC and returns their ids.
func (c *Canary) Find(s string) []uint32 {
	if len(s) < 18 {
		return nil
	}
	var ids []uint32
	for _, cand := range candidates {
		for _, m := range cand.re.FindAllStringSubmatch(s, 4) {
			raw, err := b32.DecodeString(cand.norm(m[1]))
			if err != nil || len(raw) != 10 {
				continue
			}
			id := binary.BigEndian.Uint32(raw[:4])
			if hmac.Equal(raw[4:], c.mac(cand.kind, id)) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

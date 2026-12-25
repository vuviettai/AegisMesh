// Package pseudo pseudonymizes IPs and other identifiers with HMAC-SHA256
// under a rotating key (§4.4, §15). Real IPs never leave the node; the
// control plane only sees pseudonyms. Gateways receive the current and
// previous key in the policy snapshot so feed entities keyed by pseudonym
// stay matchable across a rotation.
package pseudo

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
)

type Key struct {
	ID     string `json:"id"`
	Secret string `json:"secret"` // base64
}

type Pseudonymizer struct {
	cur  Key
	prev *Key
	cs   []byte
	ps   []byte
}

func New(cur Key, prev *Key) *Pseudonymizer {
	p := &Pseudonymizer{cur: cur, prev: prev}
	p.cs, _ = base64.StdEncoding.DecodeString(cur.Secret)
	if len(p.cs) == 0 {
		p.cs = []byte(cur.Secret)
	}
	if prev != nil {
		p.ps, _ = base64.StdEncoding.DecodeString(prev.Secret)
	}
	return p
}

func mac(secret []byte, kind, v string) string {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(kind))
	h.Write([]byte{0})
	h.Write([]byte(v))
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// Of returns the current pseudonym for value v of the given kind.
func (p *Pseudonymizer) Of(kind, v string) string {
	if v == "" {
		return ""
	}
	return mac(p.cs, kind, v)
}

// Prev returns the pseudonym under the previous key ("" if none).
func (p *Pseudonymizer) Prev(kind, v string) string {
	if v == "" || len(p.ps) == 0 {
		return ""
	}
	return mac(p.ps, kind, v)
}

func (p *Pseudonymizer) KeyID() string { return p.cur.ID }

// IP returns the IP pseudonym and the /24 (v4) or /48 (v6) subnet pseudonym.
func (p *Pseudonymizer) IP(ip string) (ipP, subnetP string) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return p.Of("ip", ip), ""
	}
	var subnet string
	if v4 := parsed.To4(); v4 != nil {
		subnet = (&net.IPNet{IP: v4.Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}).String()
	} else {
		subnet = (&net.IPNet{IP: parsed.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}).String()
	}
	return p.Of("ip", parsed.String()), p.Of("subnet", subnet)
}

// Hash is an unkeyed short hash for low-sensitivity values (UA strings, paths).
func Hash(v string) string {
	if v == "" {
		return ""
	}
	s := sha256.Sum256([]byte(v))
	return hex.EncodeToString(s[:8])
}

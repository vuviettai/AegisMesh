package policy

import (
	"time"

	"aegismesh.local/aegismesh/pkg/pseudo"
)

// BuildInput gathers what goes into a snapshot.
type BuildInput struct {
	Version      string
	Policy       SecurityPolicy
	Apps         []AppSpec
	Agents       []VerifiedAgent
	PseudoKey    pseudo.Key
	PseudoPrev   *pseudo.Key
	CanarySecret string
	TTL          time.Duration // snapshot validity; gateways keep enforcing the last valid one
	Now          time.Time
}

// Build validates nothing (call Validate first) and assembles the body.
func Build(in BuildInput) SnapshotBody {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	if in.TTL == 0 {
		in.TTL = 7 * 24 * time.Hour
	}
	apps := map[string]AppSpec{}
	for _, a := range in.Apps {
		apps[a.AppID] = a
	}
	agents := in.Agents
	if agents == nil {
		agents = []VerifiedAgent{}
	}
	return SnapshotBody{
		Version:        in.Version,
		IssuedAt:       in.Now.UTC(),
		ExpiresAt:      in.Now.Add(in.TTL).UTC(),
		PolicyName:     in.Policy.Metadata.Name,
		Policy:         in.Policy.Spec,
		Apps:           apps,
		ProbePaths:     []string{},
		VerifiedAgents: agents,
		PseudoKey:      in.PseudoKey,
		PseudoPrevKey:  in.PseudoPrev,
		CanarySecret:   in.CanarySecret,
	}
}

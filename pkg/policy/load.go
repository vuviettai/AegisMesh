package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// Bundle is a parsed multi-document YAML file.
type Bundle struct {
	Policies []SecurityPolicy
	Apps     []AppInventory
	Agents   []VerifiedAgent
}

type kindProbe struct {
	Kind string `yaml:"kind"`
}

// ParseYAML parses SecurityPolicy / AppInventory / VerifiedAgent documents.
func ParseYAML(b []byte) (*Bundle, error) {
	out := &Bundle{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for i := 0; ; i++ {
		var node yaml.Node
		if err := dec.Decode(&node); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("doc %d: %w", i, err)
		}
		var k kindProbe
		if err := node.Decode(&k); err != nil {
			return nil, err
		}
		switch k.Kind {
		case "SecurityPolicy":
			var p SecurityPolicy
			if err := node.Decode(&p); err != nil {
				return nil, fmt.Errorf("doc %d SecurityPolicy: %w", i, err)
			}
			out.Policies = append(out.Policies, p)
		case "AppInventory":
			var a AppInventory
			if err := node.Decode(&a); err != nil {
				return nil, fmt.Errorf("doc %d AppInventory: %w", i, err)
			}
			out.Apps = append(out.Apps, a)
		case "VerifiedAgent":
			var w struct {
				Spec VerifiedAgent `yaml:"spec"`
			}
			if err := node.Decode(&w); err != nil {
				return nil, fmt.Errorf("doc %d VerifiedAgent: %w", i, err)
			}
			out.Agents = append(out.Agents, w.Spec)
		case "":
			continue
		default:
			return nil, fmt.Errorf("doc %d: unknown kind %q", i, k.Kind)
		}
	}
	return out, nil
}

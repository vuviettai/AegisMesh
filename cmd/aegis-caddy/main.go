// Command aegis-caddy is Caddy with the AegisMesh adapter compiled in
// (equivalent to `xcaddy build --with .../adapters/caddy`, pinned by go.mod).
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"

	_ "aegismesh.local/aegismesh/adapters/caddy"
)

func main() { caddycmd.Main() }

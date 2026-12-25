package pathnorm

import "testing"

func TestNormalize(t *testing.T) {
	n, id := Normalize("/api/Users/123/orders/550e8400-e29b-41d4-a716-446655440000?x=1")
	if n != "/api/users/{n}/orders/{uuid}" || id != "123" {
		t.Fatalf("got %q %q", n, id)
	}
	if n, _ := Normalize("/../etc/passwd"); n != "/etc/passwd" {
		t.Fatalf("clean: %q", n)
	}
}

func TestMatcher(t *testing.T) {
	m := NewMatcher([]Route{
		{ID: "home", PathTemplate: "/", Class: "public"},
		{ID: "user", PathTemplate: "/api/users/{id}", Class: "api"},
		{ID: "user-me", PathTemplate: "/api/users/me", Class: "api"},
		{ID: "static", PathTemplate: "/static/*", Class: "static"},
	})
	cases := map[string]string{"/": "home", "/api/users/7": "user", "/api/users/me": "user-me", "/static/a/b.js": "static"}
	for p, want := range cases {
		r, ok := m.Match(p)
		if !ok || r.ID != want {
			t.Errorf("%s: got %v %v want %s", p, r.ID, ok, want)
		}
	}
	if _, ok := m.Match("/.env"); ok {
		t.Error("/.env should not match")
	}
	if _, ok := m.Match("/api/users"); ok {
		t.Error("/api/users should not match")
	}
}

func TestProbeSet(t *testing.T) {
	ps := NewProbeSet(DefaultProbeList)
	for _, p := range []string{"/.env", "/.git/config", "/backup.zip", "/site.bak", "/wp-admin/", "/actuator/health", "/.ENV"} {
		if !ps.Match(p) {
			t.Errorf("expected probe: %s", p)
		}
	}
	for _, p := range []string{"/", "/api/users/1", "/static/app.js", "/environment"} {
		if ps.Match(p) {
			t.Errorf("unexpected probe: %s", p)
		}
	}
}

package sandbox

import "testing"

func TestParseRoute(t *testing.T) {
	cases := []struct {
		name   string
		line   string
		method string
		path   string
		ok     bool
	}{
		{"express delete with param", `app.delete("/items/:id", (req, res) => {`, "DELETE", "/items/1", true},
		{"router post single quotes", "router.post('/orders', handler);", "POST", "/orders", true},
		{"put with two params", `app.put("/a/:x/b/:y", h)`, "PUT", "/a/1/b/1", true},
		{"patch", `app.patch("/p", h)`, "PATCH", "/p", true},
		{"read route is not a write", `app.get("/items", h)`, "", "", false},
		{"no route call", `const x = 1;`, "", "", false},
		{"regex path refused", `app.post(/^\/x/, h)`, "", "", false},
		{"wildcard path refused", `app.post("/files/*", h)`, "", "", false},
		{"path without leading slash refused", `app.post("items", h)`, "", "", false},
		{"path with space refused", `app.post("/a b", h)`, "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, ok := ParseRoute(c.line)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if !ok {
				return
			}
			if r.Method != c.method || r.Path != c.path {
				t.Fatalf("got %s %s, want %s %s", r.Method, r.Path, c.method, c.path)
			}
		})
	}
}

func TestIsExpress(t *testing.T) {
	if !IsExpress([]byte(`{"dependencies":{"express":"4.21.2"}}`)) {
		t.Fatal("express dependency not detected")
	}
	if IsExpress([]byte(`{"dependencies":{"fastify":"4.0.0"}}`)) {
		t.Fatal("fastify detected as express")
	}
	if IsExpress([]byte(`{"dependencies":{"next":"14.0.0"}}`)) {
		t.Fatal("next detected as express")
	}
	if IsExpress([]byte(`not json`)) {
		t.Fatal("invalid json detected as express")
	}
}

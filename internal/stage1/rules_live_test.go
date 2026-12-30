package stage1

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// liveFixture is one file of a variant app written at test time. Secrets
// are assembled from parts so no credential-shaped literal sits in source.
type liveFixture struct {
	path  string
	lines []string
	// want lists redgreen rule suffixes expected on this file. An empty
	// list means the file must stay clean.
	want []string
}

func liveFixtures() []liveFixture {
	secret := strings.Join([]string{"Tr0ub", "4dor!", "91Xk#", "mQ2"}, "")
	return []liveFixture{
		{path: "app/api/notes/[id]/route.ts", want: []string{"auth.nextjs-write-without-check"}, lines: []string{
			"import { prisma } from \"@/lib/db\";",
			"export async function DELETE(req: Request, { params }: { params: { id: string } }) {",
			"  await prisma.note.delete({ where: { id: params.id } });",
			"  return new Response(null, { status: 204 });",
			"}",
		}},
		{path: "app/api/items/route.ts", want: []string{"auth.nextjs-write-without-check"}, lines: []string{
			"import { db } from \"@/lib/db\";",
			"export async function POST(req: Request) {",
			"  const body = await req.json();",
			"  await db.item.create({ data: body });",
			"  return Response.json({ ok: true });",
			"}",
		}},
		{path: "app/api/orders/[id]/route.ts", want: []string{"auth.nextjs-sql-write-without-check"}, lines: []string{
			"import { db } from \"@/lib/db\";",
			"export async function DELETE(_req: Request, { params }: { params: { id: string } }) {",
			"  await db.query(\"DELETE FROM orders WHERE id = $1\", [params.id]);",
			"  return new Response(null, { status: 204 });",
			"}",
		}},
		{path: "app/api/orders/[id]/owned.ts", want: nil, lines: []string{
			"import { auth } from \"@/lib/auth\";",
			"import { db } from \"@/lib/db\";",
			"export async function DELETE(req: Request, { params }: { params: { id: string } }) {",
			"  const user = await auth(req);",
			"  if (!user) return new Response(null, { status: 401 });",
			"  await db.query(\"DELETE FROM orders WHERE id = $1 AND owner = $2\", [params.id, user.id]);",
			"  return new Response(null, { status: 204 });",
			"}",
		}},
		{path: "routes/raw.js", want: []string{"auth.express-write-without-check"}, lines: []string{
			"app.delete(\"/orders/:id\", (req, res) => {",
			"  db.query(\"DELETE FROM orders WHERE id = $1\", [req.params.id]);",
			"  res.sendStatus(204);",
			"});",
			"app.delete(\"/orders/:id/owned\", requireAuth, (req, res) => {",
			"  db.query(\"DELETE FROM orders WHERE id = $1 AND owner = $2\", [req.params.id, req.user.id]);",
			"  res.sendStatus(204);",
			"});",
		}},
		{path: "app/api/guarded/route.ts", want: nil, lines: []string{
			"import { getServerSession } from \"next-auth\";",
			"import { prisma } from \"@/lib/db\";",
			"export async function DELETE(req: Request, { params }: { params: { id: string } }) {",
			"  const session = await getServerSession();",
			"  if (!session) return new Response(null, { status: 401 });",
			"  await prisma.note.delete({ where: { id: params.id } });",
			"  return new Response(null, { status: 204 });",
			"}",
		}},
		{path: "app/api/owned/route.ts", want: nil, lines: []string{
			"import { prisma } from \"@/lib/db\";",
			"import { auth } from \"@/lib/auth\";",
			"export async function PATCH(req: Request, { params }: { params: { id: string } }) {",
			"  const session = await auth();",
			"  await prisma.note.update({ where: { id: params.id, userId: session.user.id }, data: { body: \"x\" } });",
			"  return new Response(null, { status: 204 });",
			"}",
		}},
		{path: "app/api/search/route.ts", want: []string{"injection.sql-string-concat"}, lines: []string{
			"import { db } from \"@/lib/db\";",
			"export async function GET(req: Request) {",
			"  const q = new URL(req.url).searchParams.get(\"q\");",
			"  const rows = await db.query(\"SELECT * FROM products WHERE name = '\" + q + \"'\");",
			"  return Response.json(rows);",
			"}",
		}},
		{path: "app/api/search/param/route.ts", want: nil, lines: []string{
			"import { db } from \"@/lib/db\";",
			"export async function GET(req: Request) {",
			"  const q = new URL(req.url).searchParams.get(\"q\");",
			"  const rows = await db.query(\"SELECT * FROM products WHERE name = $1\", [q]);",
			"  return Response.json(rows);",
			"}",
		}},
		{path: "routes/express.js", want: []string{
			"auth.express-write-without-check",
			"auth.express-middleware-write-without-check",
		}, lines: []string{
			"const express = require(\"express\");",
			"const app = express();",
			"app.delete(\"/orders/:id\", (req, res) => {",
			"  db.order.delete({ where: { id: req.params.id } });",
			"  res.sendStatus(204);",
			"});",
			"app.post(\"/logs\", logger, (req, res) => {",
			"  db.log.create({ data: { body: req.body.text } });",
			"  res.sendStatus(201);",
			"});",
			"app.post(\"/notes\", requireAuth, (req, res) => {",
			"  db.note.create({ data: { body: req.body.text } });",
			"  res.sendStatus(201);",
			"});",
			"app.put(\"/items/:id\", async (req, res) => {",
			"  if (!req.user) return res.sendStatus(401);",
			"  await db.item.update({ where: { id: req.params.id }, data: req.body });",
			"  res.sendStatus(204);",
			"});",
			"app.get(\"/items\", (req, res) => { res.json(db.item.findMany()); });",
		}},
		{path: "db/query.py", want: []string{"injection.sql-string-concat"}, lines: []string{
			"def find(cur, name):",
			"    cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")",
			"    return cur.fetchall()",
		}},
		{path: "config/settings.js", want: []string{"secrets.hardcoded-credential"}, lines: []string{
			"module.exports = {",
			"  dbPassword: \"" + secret + "\",",
			"};",
		}},
		{path: "config/settings_env.js", want: nil, lines: []string{
			"module.exports = {",
			"  dbPassword: process.env.DB_PASSWORD,",
			"};",
		}},
		{path: "Dockerfile.worker", want: []string{"dockerfile.healthcheck-none"}, lines: []string{
			"FROM node:22-alpine",
			"WORKDIR /app",
			"HEALTHCHECK NONE",
			"USER node",
		}},
		{path: "Dockerfile.web", want: nil, lines: []string{
			"FROM node:22-alpine",
			"HEALTHCHECK CMD node health.js",
			"USER node",
		}},
	}
}

// TestLiveRedgreenRules runs the real opengrep image over variant apps
// outside bench/. It needs a Docker daemon and the opengrep image, so it
// only runs when REDGREEN_LIVE_TESTS=1.
func TestLiveRedgreenRules(t *testing.T) {
	if os.Getenv("REDGREEN_LIVE_TESTS") != "1" {
		t.Skip("set REDGREEN_LIVE_TESTS=1 to run opengrep against variant apps")
	}
	src := t.TempDir()
	for _, fx := range liveFixtures() {
		full := filepath.Join(src, fx.path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(strings.Join(fx.lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	if err := os.Chmod(out, 0o777); err != nil {
		t.Fatal(err)
	}
	rulesDir := t.TempDir()
	if err := writeRules(rulesDir); err != nil {
		t.Fatal(err)
	}
	spec := opengrepSpec(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	err := NewDocker().Run(ctx, RunOptions{
		Image:   spec.image,
		Args:    spec.args,
		Network: spec.network,
		Env:     []string{"HOME=/tmp"},
		Mounts: []Mount{
			{Source: src, Target: "/src", ReadOnly: true},
			{Source: out, Target: "/out"},
			{Source: rulesDir, Target: "/rules", ReadOnly: true},
		},
	})
	if err != nil {
		t.Fatalf("opengrep run: %v", err)
	}
	fs, parsed, err := collectSARIF(out, maxSARIFReportSize)
	if err != nil || parsed == 0 {
		t.Fatalf("no SARIF from opengrep: %v", err)
	}

	got := map[string][]string{}
	for _, f := range fs {
		if i := strings.Index(f.RuleID, "redgreen."); i >= 0 {
			path := strings.TrimPrefix(f.Location.Path, "/src/")
			got[path] = append(got[path], f.RuleID[i+len("redgreen."):])
		}
	}
	for _, fx := range liveFixtures() {
		hits := got[fx.path]
		if len(fx.want) == 0 {
			if len(hits) > 0 {
				t.Errorf("%s: safe variant flagged by %v", fx.path, hits)
			}
			continue
		}
		for _, w := range fx.want {
			found := false
			for _, h := range hits {
				if strings.HasSuffix(h, w) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: want a %s finding, got %v", fx.path, w, hits)
			}
		}
	}
}

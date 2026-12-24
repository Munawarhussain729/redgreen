package sandbox

import (
	"encoding/json"
	"regexp"
	"strings"
)

// routeRe matches a write route registration such as app.delete("/items/:id"
// or router.post('/orders'. Only literal paths made of safe characters match,
// so regexes, wildcards and whitespace are refused rather than guessed at.
var routeRe = regexp.MustCompile(`\.(post|put|patch|delete)\(\s*["'\x60](/[A-Za-z0-9/_:.-]*)["'\x60]`)

// paramRe finds Express path parameters such as :id.
var paramRe = regexp.MustCompile(`:[A-Za-z_][A-Za-z0-9_]*`)

// Route is the request the sandbox replays: the method and a concrete path
// with every parameter filled with "1".
type Route struct {
	Method string
	Path   string
}

// ParseRoute reads a write route from one source line. It returns false for
// read routes, lines without a route, and paths it cannot turn into a plain URL.
func ParseRoute(line string) (Route, bool) {
	m := routeRe.FindStringSubmatch(line)
	if m == nil {
		return Route{}, false
	}
	return Route{Method: strings.ToUpper(m[1]), Path: paramRe.ReplaceAllString(m[2], "1")}, true
}

// IsExpress reports whether a package.json declares express as a dependency.
// Anything that does not parse is not treated as Express.
func IsExpress(pkgJSON []byte) bool {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(pkgJSON, &pkg); err != nil {
		return false
	}
	_, ok := pkg.Dependencies["express"]
	if !ok {
		_, ok = pkg.DevDependencies["express"]
	}
	return ok
}

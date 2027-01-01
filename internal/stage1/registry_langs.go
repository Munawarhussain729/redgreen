package stage1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"path/filepath"
	"strings"
)

// The registry ruleset holds a rule for many languages, and opengrep runs all
// of them against every file. A rule for a language the tree does not contain
// cannot match anything, so it is left out. The filter is conservative: a rule
// is dropped only when every language it names is one redgreen knows, and none
// of them occurs in the tree. Generic and regex rules, rules naming an unknown
// language, and rules without a language always stay. So does everything, when
// the tree holds a file redgreen cannot classify, and a YAML bundle, which is
// not parsed.

// languageExts maps a lower-case file extension to the languages that analyse
// it. A file that could be read as more than one language counts for each.
var languageExts = map[string][]string{
	".py":         {"python"},
	".pyi":        {"python"},
	".js":         {"javascript"},
	".jsx":        {"javascript"},
	".mjs":        {"javascript"},
	".cjs":        {"javascript"},
	".ts":         {"javascript", "typescript"},
	".tsx":        {"javascript", "typescript"},
	".mts":        {"javascript", "typescript"},
	".cts":        {"javascript", "typescript"},
	".java":       {"java"},
	".go":         {"go"},
	".rb":         {"ruby"},
	".php":        {"php"},
	".scala":      {"scala"},
	".sc":         {"scala"},
	".sol":        {"solidity"},
	".cs":         {"csharp"},
	".kt":         {"kotlin"},
	".kts":        {"kotlin"},
	".c":          {"c", "cpp"},
	".h":          {"c", "cpp"},
	".cc":         {"c", "cpp"},
	".cpp":        {"c", "cpp"},
	".cxx":        {"c", "cpp"},
	".hh":         {"c", "cpp"},
	".hpp":        {"c", "cpp"},
	".hxx":        {"c", "cpp"},
	".ml":         {"ocaml"},
	".mli":        {"ocaml"},
	".clj":        {"clojure"},
	".cljs":       {"clojure"},
	".cljc":       {"clojure"},
	".edn":        {"clojure"},
	".rs":         {"rust"},
	".swift":      {"swift"},
	".lua":        {"lua"},
	".html":       {"html"},
	".htm":        {"html"},
	".json":       {"json"},
	".yaml":       {"yaml"},
	".yml":        {"yaml"},
	".tf":         {"hcl", "terraform"},
	".tfvars":     {"hcl", "terraform"},
	".hcl":        {"hcl", "terraform"},
	".sh":         {"bash"},
	".bash":       {"bash"},
	".zsh":        {"bash"},
	".dockerfile": {"dockerfile"},
}

// ignoredExts are file types no registry language analyses. A file with one
// of them never makes the filter give up. Only extensions that are clearly not
// source code belong here.
var ignoredExts = map[string]bool{
	".md": true, ".markdown": true, ".txt": true, ".rst": true, ".adoc": true,
	".csv": true, ".tsv": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".webp": true, ".bmp": true,
	".pdf": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true,
	".eot": true, ".mp3": true, ".mp4": true, ".mov": true, ".zip": true,
	".gz": true, ".tgz": true, ".tar": true, ".bz2": true, ".xz": true,
	".7z": true, ".jar": true, ".class": true, ".lock": true, ".css": true,
	".scss": true, ".sass": true, ".less": true, ".map": true, ".sarif": true,
	".toml": true, ".ini": true, ".cfg": true, ".env": true, ".properties": true,
	".xml": true,
}

// ignoredNames are extensionless files that are documentation or repository
// metadata rather than code.
var ignoredNames = map[string]bool{
	"license": true, "notice": true, "readme": true, "changelog": true,
	"authors": true, "codeowners": true, ".gitignore": true,
	".gitattributes": true,
	".npmrc":         true, ".nvmrc": true, ".tool-versions": true, "makefile": true,
	"go.mod": true, "go.sum": true, ".editorconfig": true, ".dockerignore": true,
}

// langAliases maps the names rules use for a language to the name in
// languageExts. Names are compared lower-case.
var langAliases = map[string]string{
	"js": "javascript", "ts": "typescript", "kt": "kotlin", "c#": "csharp",
	"cs": "csharp", "sh": "bash", "shell": "bash", "py": "python",
	"yml": "yaml", "tf": "terraform", "golang": "go", "rb": "ruby",
}

// treeLanguages is what the scanned tree holds, as far as the filter can tell.
type treeLanguages struct {
	langs map[string]bool
	// unknown is set by a file redgreen cannot classify. Every rule is then kept.
	unknown bool
}

// scanLanguages walks root and records the languages of the files in it. The
// walk stops at the first unknown file.
func scanLanguages(root string) treeLanguages {
	tl := treeLanguages{langs: map[string]bool{}}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			// A tree that cannot be read may hide anything.
			tl.unknown = true
			return filepath.SkipAll
		}
		if d.IsDir() {
			if p != root && (d.Name() == ".git" || d.Name() == ".redgreen") {
				return filepath.SkipDir
			}
			return nil
		}
		if !classifyFile(d.Name(), tl.langs) {
			tl.unknown = true
			return filepath.SkipAll
		}
		return nil
	})
	return tl
}

// classifyFile adds the languages of one file name to langs. It reports false
// when the file's type is not known.
func classifyFile(name string, langs map[string]bool) bool {
	lower := strings.ToLower(name)
	if lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.") || lower == "containerfile" || strings.HasPrefix(lower, "containerfile.") {
		langs["dockerfile"] = true
		return true
	}
	if ignoredNames[lower] {
		return true
	}
	ext := filepath.Ext(lower)
	if ls, ok := languageExts[ext]; ok {
		for _, l := range ls {
			langs[l] = true
		}
		return true
	}
	return ignoredExts[ext]
}

// knownLanguages is every language the filter can place a file in.
var knownLanguages = func() map[string]bool {
	known := map[string]bool{"generic": true, "regex": true}
	for _, ls := range languageExts {
		for _, l := range ls {
			known[l] = true
		}
	}
	return known
}()

// ruleKept reports whether a rule with these languages must stay in the
// ruleset for a tree with these languages.
func ruleKept(languages []string, tl treeLanguages) bool {
	if len(languages) == 0 {
		return true
	}
	for _, name := range languages {
		lang := strings.ToLower(name)
		if alias, ok := langAliases[lang]; ok {
			lang = alias
		}
		if !knownLanguages[lang] || lang == "generic" || lang == "regex" || tl.langs[lang] {
			return true
		}
	}
	return false
}

// filterRegistryRules returns the ruleset to load for a tree, and its SHA-256
// as hex. The input is returned unchanged whenever filtering is not safe: a
// YAML bundle, a tree with an unknown file, a bundle that does not parse, or a
// filter that would leave no rules.
func filterRegistryRules(body []byte, tl treeLanguages) ([]byte, string) {
	full := sha256.Sum256(body)
	unchanged := func() ([]byte, string) { return body, hex.EncodeToString(full[:]) }
	if tl.unknown || len(body) == 0 || body[0] != '{' {
		return unchanged()
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return unchanged()
	}
	var rules []json.RawMessage
	if err := json.Unmarshal(doc["rules"], &rules); err != nil || len(rules) == 0 {
		return unchanged()
	}
	kept := make([]json.RawMessage, 0, len(rules))
	for _, raw := range rules {
		var rule struct {
			Languages []string `json:"languages"`
		}
		if err := json.Unmarshal(raw, &rule); err != nil {
			return unchanged()
		}
		if ruleKept(rule.Languages, tl) {
			kept = append(kept, raw)
		}
	}
	if len(kept) == 0 || len(kept) == len(rules) {
		return unchanged()
	}
	// Other top-level keys, such as the registry's "missed" list, are kept as
	// they are.
	keptRaw, err := json.Marshal(kept)
	if err != nil {
		return unchanged()
	}
	doc["rules"] = keptRaw
	out, err := json.Marshal(doc)
	if err != nil {
		return unchanged()
	}
	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:])
}

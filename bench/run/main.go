package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Answers struct {
	App   string `json:"app"`
	Items []Item `json:"item,omitempty"`
	// actual field is "items"
	Entries []Item `json:"items"`
}

type Item struct {
	ID         string `json:"id"`
	Class      string `json:"class"`
	File       string `json:"file"`
	Line       int    `json:"line,omitempty"`
	Package    string `json:"package,omitempty"`
	Vulnerable bool   `json:"vulnerable"`
}

func (a *Answers) allItems() []Item {
	if len(a.Entries) > 0 {
		return a.Entries
	}
	return a.Items
}

type Finding struct {
	ID         string            `json:"id"`
	Tool       string            `json:"tool"`
	RuleID     string            `json:"ruleId"`
	Message    string            `json:"message"`
	Location   Location          `json:"location"`
	Properties map[string]string `json:"properties,omitempty"`
}

type Location struct {
	Path      string `json:"path"`
	StartLine int    `json:"startLine,omitempty"`
	EndLine   int    `json:"endLine,omitempty"`
}

type SARIFReport struct {
	Runs []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name string `json:"name"`
}

type SARIFResult struct {
	RuleID     string         `json:"ruleId"`
	Message    SARIFMessage   `json:"message"`
	Locations  []SARIFLoc     `json:"locations,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFLoc struct {
	PhysicalLocation SARIFPhys `json:"physicalLocation"`
}

type SARIFPhys struct {
	ArtifactLocation SARIFArt     `json:"artifactLocation"`
	Region           *SARIFRegion `json:"region,omitempty"`
}

type SARIFArt struct {
	URI string `json:"uri"`
}

type SARIFRegion struct {
	StartLine int `json:"startLine,omitempty"`
	EndLine   int `json:"endLine,omitempty"`
}

type ProofRecord struct {
	Finding Finding     `json:"finding"`
	Result  ProofResult `json:"result"`
}

type ProofResult struct {
	FindingID string `json:"findingId"`
	Verdict   string `json:"verdict"`
}

type ProofsDoc struct {
	Results []ProofRecord `json:"results"`
}

type StatusEntry struct {
	FindingID string `json:"findingId"`
	State     string `json:"state"`
}

type Match struct {
	Item    Item
	Finding Finding
}

type AppReport struct {
	App             string
	TotalVulnerable int
	TotalTraps      int
	ScanRecall      int
	TrapsFlagged    int
	VulnConfirmed   int
	VulnRefuted     int
	TrapsConfirmed  int
	LockedRed       int
	TurnedGreen     int
	StillRed        int
	ScanSeconds     float64
	Missed          []Item
	Wrong           []string
	Unlisted        []Finding
}

func main() {
	root, err := os.Getwd()
	if err != nil {
		fatal(err)
	}
	appsDir := filepath.Join(root, "bench", "apps")
	apps, err := discoverApps(appsDir)
	if err != nil {
		fatal(err)
	}
	if len(apps) == 0 {
		fatal(fmt.Errorf("no apps found in %s", appsDir))
	}

	bin, err := buildBinary(root)
	if err != nil {
		fatal(err)
	}
	defer os.Remove(bin)

	var reports []AppReport
	for _, app := range apps {
		rep, err := runApp(root, bin, filepath.Join(appsDir, app))
		if err != nil {
			fatal(fmt.Errorf("%s: %w", app, err))
		}
		reports = append(reports, rep)
	}

	md := renderMarkdown(reports)
	fmt.Print(md)
	if err := os.WriteFile(filepath.Join(root, "bench", "RESULTS.md"), []byte(md), 0o644); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func discoverApps(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var apps []string
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, e.Name(), "answers.json")); err == nil {
			apps = append(apps, e.Name())
		}
	}
	sort.Strings(apps)
	return apps, nil
}

func buildBinary(root string) (string, error) {
	f, err := os.CreateTemp("", "redgreen-bench-*")
	if err != nil {
		return "", err
	}
	bin := f.Name()
	f.Close()
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/redgreen")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		os.Remove(bin)
		return "", fmt.Errorf("build redgreen: %v\n%s", err, out)
	}
	return bin, nil
}
func runApp(root, bin, appDir string) (AppReport, error) {
	ans, err := readAnswers(filepath.Join(appDir, "answers.json"))
	if err != nil {
		return AppReport{}, err
	}
	appName := ans.App
	if appName == "" {
		appName = filepath.Base(appDir)
	}

	work, err := prepareWork(appDir)
	if err != nil {
		return AppReport{}, err
	}
	defer os.RemoveAll(filepath.Dir(work))

	scanSeconds, err := runScan(bin, work)
	if err != nil {
		return AppReport{}, fmt.Errorf("scan: %w", err)
	}
	if _, err := runCmd(bin, work, "prove", work); err != nil {
		return AppReport{}, fmt.Errorf("prove: %w", err)
	}
	if _, err := runCmd(bin, work, "lock", work); err != nil {
		// lock exits non-zero when it rejects generated tests; keep going if state was written.
		if _, statErr := os.Stat(filepath.Join(work, ".redgreen", "tests", "status.json")); statErr != nil {
			return AppReport{}, fmt.Errorf("lock: %w", err)
		}
	}

	scanFindings, err := loadFindings(filepath.Join(work, ".redgreen", "findings.sarif"))
	if err != nil {
		return AppReport{}, fmt.Errorf("read findings: %w", err)
	}
	proofs, err := loadProofs(filepath.Join(work, ".redgreen", "proofs.json"))
	if err != nil {
		return AppReport{}, fmt.Errorf("read proofs: %w", err)
	}
	lockStates, err := loadStatus(filepath.Join(work, ".redgreen", "tests", "status.json"))
	if err != nil {
		return AppReport{}, fmt.Errorf("read status: %w", err)
	}

	if err := applyOverlay(filepath.Join(appDir, "fixed"), work); err != nil {
		return AppReport{}, fmt.Errorf("apply fixed overlay: %w", err)
	}
	if _, err := runCmd(bin, work, "lock", "--verify", work); err != nil {
		return AppReport{}, fmt.Errorf("lock --verify: %w", err)
	}
	verifyStates, err := loadStatus(filepath.Join(work, ".redgreen", "tests", "status.json"))
	if err != nil {
		return AppReport{}, fmt.Errorf("read verify status: %w", err)
	}

	rep := ScoreApp(appName, ans.allItems(), scanFindings, proofs, lockStates, verifyStates, scanSeconds)
	return rep, nil
}

func readAnswers(path string) (*Answers, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a Answers
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &a, nil
}

func prepareWork(appDir string) (string, error) {
	tmp, err := os.MkdirTemp("", "rgbench-*")
	if err != nil {
		return "", err
	}
	work := filepath.Join(tmp, "app")
	if err := os.MkdirAll(work, 0o755); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	src := filepath.Join(appDir, "src")
	if err := copyTree(src, work, true); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	if err := gitInit(work); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	return work, nil
}

func copyTree(src, dst string, dropTmpl bool) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if dropTmpl && strings.HasSuffix(target, ".tmpl") {
			target = strings.TrimSuffix(target, ".tmpl")
			b = []byte(materialize(string(b)))
		}
		return os.WriteFile(target, b, info.Mode().Perm())
	})
}

func materialize(s string) string {
	repl := map[string]string{
		"{{AWS_KEY}}":      makeAWSKey(),
		"{{GITHUB_TOKEN}}": makeGitHubToken(),
		"{{PASSWORD}}":     makePassword(),
	}
	out := s
	for k, v := range repl {
		out = strings.ReplaceAll(out, k, v)
	}
	return out
}

func makeAWSKey() string {
	// Assemble from pieces so this source does not contain a scannable secret.
	prefix := "AK" + "IA"
	parts := []string{"Q7", "X2", "M9", "LP", "4Z", "RT", "8K", "HN"}
	return prefix + strings.Join(parts, "")
}

func makeGitHubToken() string {
	prefix := "gh" + "p_"
	parts := []string{"A9mK2x", "Pq7Ln4", "Rt8Yw3", "Zs6Hd1", "Bv5Jc0", "Xf2"}
	return prefix + strings.Join(parts, "")
}

func makePassword() string {
	parts := []string{"Tr", "0ub", "4dor", "!", "91", "Xk", "#m", "Q2"}
	return strings.Join(parts, "")
}

func gitInit(dir string) error {
	cmds := [][]string{
		{"git", "init"},
		{"git", "config", "user.email", "bench@example.com"},
		{"git", "config", "user.name", "bench"},
		{"git", "add", "."},
		{"git", "commit", "-m", "fixture"},
	}
	for _, c := range cmds {
		cmd := exec.Command(c[0], c[1:]...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %v\n%s", strings.Join(c, " "), err, out)
		}
	}
	return nil
}

func runScan(bin, dir string) (float64, error) {
	start := time.Now()
	_, err := runCmd(bin, dir, "scan", dir)
	if err != nil {
		return 0, err
	}
	return time.Since(start).Seconds(), nil
}

func runCmd(bin, cwd string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	cmd.Dir = cwd
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out), nil
}

func applyOverlay(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.HasSuffix(target, ".tmpl") {
			target = strings.TrimSuffix(target, ".tmpl")
			b = []byte(materialize(string(b)))
		}
		return os.WriteFile(target, b, 0o644)
	})
}

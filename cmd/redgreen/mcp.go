package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/scrub"

	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/mcp"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

const mcpUsage = "usage: redgreen mcp [--root dir] [--allow-triage] [--allow-verify] [--scanner-timeout duration] [--test-timeout duration]"

func runMCP(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	root := fs.String("root", "", "only allow tools on directories under this root (default: working directory)")
	allowTriage := fs.Bool("allow-triage", false, "also serve redgreen_triage, which sends redacted findings to an AI CLI")
	allowVerify := fs.Bool("allow-verify", false, "also serve redgreen_verify, which runs the shell scripts in the project's .redgreen/tests/")
	timeout := fs.Duration("scanner-timeout", stage1.DefaultToolTimeout, "time limit for each scanner (default 10m)")
	testTimeout := fs.Duration("test-timeout", locktest.DefaultTestTimeout, "time limit for each saved test (default 30s)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *timeout <= 0 || *testTimeout <= 0 {
		fmt.Fprintln(os.Stderr, mcpUsage)
		return 2
	}
	base := *root
	if base == "" {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcp:", scrub.Line(err.Error()))
			return 1
		}
		base = wd
	}

	srv, err := mcp.NewServer("redgreen", version, base)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcp:", scrub.Line(err.Error()))
		return 1
	}
	tools := mcpTools(*allowTriage, *allowVerify, *timeout, *testTimeout)
	for _, t := range tools {
		srv.Register(t)
	}

	// Stdout carries protocol messages only, so this goes to stderr.
	fmt.Fprintf(os.Stderr, "mcp: serving %d tools, root %s\n", len(tools), base)
	if err := srv.Serve(ctx, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "mcp:", scrub.Line(err.Error()))
		return 1
	}
	return 0
}

func mcpTools(allowTriage, allowVerify bool, timeout, testTimeout time.Duration) []mcp.Tool {
	tools := []mcp.Tool{
		{
			Name:         "redgreen_scan",
			Description:  "run the scanners and write .redgreen/findings.sarif",
			Annotations:  writesLocal,
			OutputSchema: scanOutputSchema,
			Run:          toolScan(timeout),
		},
		{
			Name:         "redgreen_prove",
			Description:  "re-check each finding with non-AI oracles and write .redgreen/proofs.json",
			Annotations:  writesLocal,
			OutputSchema: proveOutputSchema,
			Run:          toolProve,
		},
		{
			Name:         "redgreen_lock",
			Description:  "write a red regression test per confirmed finding into .redgreen/tests/",
			Annotations:  writesLocal,
			OutputSchema: lockOutputSchema,
			Run:          toolLock(testTimeout),
		},
		{
			Name:         "redgreen_report",
			Description:  "write .redgreen/report.md and .redgreen/report.sarif",
			Annotations:  writesLocal,
			OutputSchema: reportOutputSchema,
			Run:          toolReport,
		},
	}
	if allowVerify {
		tools = append(tools, mcp.Tool{
			Name:         "redgreen_verify",
			Description:  "run the shell scripts in the project's .redgreen/tests/: green means fixed, red means still there; red lists the tests still failing with file and evidence",
			Annotations:  runsScripts,
			OutputSchema: lockOutputSchema,
			Run:          toolVerify(testTimeout),
		}, mcp.Tool{
			Name:         "redgreen_check",
			Description:  "scan, prove and run the saved tests, then judge against .redgreen-baseline.json; pass=false lists new findings and still-red tests (file, line, verdict, evidence); done when pass is true",
			Annotations:  runsScripts,
			OutputSchema: checkOutputSchema,
			Run:          toolCheck(timeout, testTimeout),
		})
	}
	if allowTriage {
		tools = append(tools, mcp.Tool{
			Name:         "redgreen_triage",
			Description:  "judge findings with a local AI CLI (sends redacted finding details to that provider)",
			Annotations:  sendsExternal,
			OutputSchema: triageOutputSchema,
			Run:          toolTriage,
		})
	}
	return tools
}

func toolScan(timeout time.Duration) func(context.Context, string, json.RawMessage) (mcp.Result, error) {
	return func(ctx context.Context, dir string, _ json.RawMessage) (mcp.Result, error) {
		s, err := scanDirWithTimeout(ctx, dir, timeout)
		if err != nil {
			return mcp.Result{}, err
		}
		return mcp.Result{Text: s.text(), Structured: s}, nil
	}
}

func toolProve(ctx context.Context, dir string, _ json.RawMessage) (mcp.Result, error) {
	s, err := proveDir(ctx, dir)
	if err != nil {
		return mcp.Result{}, err
	}
	return mcp.Result{Text: s.text(), Structured: s}, nil
}

func toolLock(testTimeout time.Duration) func(context.Context, string, json.RawMessage) (mcp.Result, error) {
	return func(ctx context.Context, dir string, _ json.RawMessage) (mcp.Result, error) {
		s, err := lockDirWithTimeout(ctx, dir, false, testTimeout)
		if err != nil {
			return mcp.Result{}, err
		}
		return mcp.Result{Text: s.text(), Structured: s}, nil
	}
}

func toolVerify(testTimeout time.Duration) func(context.Context, string, json.RawMessage) (mcp.Result, error) {
	return func(ctx context.Context, dir string, _ json.RawMessage) (mcp.Result, error) {
		s, err := lockDirWithTimeout(ctx, dir, true, testTimeout)
		if err != nil {
			return mcp.Result{}, err
		}
		return mcp.Result{Text: s.text(), Structured: s}, nil
	}
}

func toolCheck(timeout, testTimeout time.Duration) func(context.Context, string, json.RawMessage) (mcp.Result, error) {
	return func(ctx context.Context, dir string, _ json.RawMessage) (mcp.Result, error) {
		s, err := checkDirWithTimeout(ctx, dir, true, timeout, testTimeout)
		if err != nil {
			return mcp.Result{}, err
		}
		return mcp.Result{Text: s.text(), Structured: s}, nil
	}
}

func toolReport(_ context.Context, dir string, _ json.RawMessage) (mcp.Result, error) {
	s, err := reportDir(dir)
	if err != nil {
		return mcp.Result{}, err
	}
	return mcp.Result{Text: s.text(), Structured: s}, nil
}

func toolTriage(ctx context.Context, dir string, _ json.RawMessage) (mcp.Result, error) {
	s, err := triageDir(ctx, dir, 0, 0, nil)
	if err != nil {
		return mcp.Result{}, err
	}
	return mcp.Result{Text: s.text(), Structured: s}, nil
}

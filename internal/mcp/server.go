// Package mcp implements a stdio MCP server: newline-delimited
// JSON-RPC 2.0 on stdin and stdout. Stdout carries protocol messages
// only; diagnostics belong on stderr. Every tool's dir argument is
// resolved to an absolute path and checked against a fixed root.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// protocolVersion is the newest MCP revision the server speaks. A
// client asking for an older known revision gets its own version back.
const protocolVersion = "2025-06-18"

var knownVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

const maxRequestLineSize = 4 << 20

// Result is what a tool produces: a short human summary plus
// structured data for the client.
type Result struct {
	Text       string
	Structured any
}

// Tool is one callable command. Run gets the target directory already
// resolved to an absolute path inside the server root, plus the raw
// arguments in case a tool ever needs more than dir.
type Tool struct {
	Name        string
	Description string
	Run         func(ctx context.Context, dir string, args json.RawMessage) (Result, error)
}

// Server answers MCP requests and keeps every tool's dir inside a root.
type Server struct {
	name    string
	version string
	root    string
	tools   []Tool
	byName  map[string]Tool

	mu       sync.Mutex
	out      io.Writer
	inflight map[string]context.CancelFunc
	locks    map[string]*sync.Mutex
	wg       sync.WaitGroup
}

// NewServer resolves root to a canonical absolute path; every dir a
// tool touches must live under it.
func NewServer(name, version, root string) (*Server, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("mcp: resolve root: %w", err)
	}
	return &Server{
		name:     name,
		version:  version,
		root:     resolved,
		byName:   map[string]Tool{},
		inflight: map[string]context.CancelFunc{},
		locks:    map[string]*sync.Mutex{},
	}, nil
}

// Register adds a tool under its name.
func (s *Server) Register(t Tool) {
	s.tools = append(s.tools, t)
	s.byName[t.Name] = t
}

// Serve reads newline-delimited requests from in and writes responses
// to out until EOF or ctx cancellation. Each request runs in its own
// goroutine so a cancellation notification can interrupt a running
// tool; Serve returns once in-flight work has drained.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	s.mu.Lock()
	s.out = out
	s.mu.Unlock()

	type inputLine struct {
		data      []byte
		oversized bool
	}
	lines := make(chan inputLine)
	readErr := make(chan error, 1)
	go func() {
		r := bufio.NewReader(in)
		for {
			line, oversized, err := readRequestLine(r, maxRequestLineSize)
			if oversized || len(bytes.TrimSpace(line)) > 0 {
				select {
				case lines <- inputLine{data: bytes.TrimSpace(line), oversized: oversized}:
				case <-ctx.Done():
					readErr <- ctx.Err()
					return
				}
			}
			if err != nil {
				readErr <- err
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			s.wg.Wait()
			return ctx.Err()
		case err := <-readErr:
			// The reader can also report cancellation when it cannot send a
			// line. Drain the tools on that path as well.
			if ctx.Err() != nil {
				s.wg.Wait()
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) {
				s.wg.Wait()
				return nil
			}
			return err
		case line := <-lines:
			if line.oversized {
				s.write(response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: codeInvalidRequest, Message: fmt.Sprintf("request line exceeds size limit of %d bytes", maxRequestLineSize)}})
			} else {
				s.handle(ctx, line.data)
			}
		}
	}
}

// readRequestLine stores at most limit bytes and drains an oversized line
// through its newline so the next request can still be handled.
func readRequestLine(r *bufio.Reader, limit int) ([]byte, bool, error) {
	line := make([]byte, 0, min(limit, 4096))
	oversized := false
	for {
		b, err := r.ReadByte()
		if err != nil {
			return line, oversized, err
		}
		if b == '\n' {
			return line, oversized, nil
		}
		if len(line) < limit {
			line = append(line, b)
		} else {
			oversized = true
		}
	}
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) handle(ctx context.Context, line []byte) {
	var msg message
	if err := json.Unmarshal(line, &msg); err != nil {
		s.write(response{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: codeParse, Message: "parse error"},
		})
		return
	}
	if len(msg.ID) == 0 {
		// Notifications are never answered; a malformed one is dropped.
		if msg.JSONRPC == "2.0" {
			s.notify(msg)
		}
		return
	}
	if msg.JSONRPC != "2.0" || msg.Method == "" {
		s.write(response{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Error:   &rpcError{Code: codeInvalidRequest, Message: "invalid request"},
		})
		return
	}
	s.start(ctx, msg)
}

// start runs a request in the background and registers it so a
// notifications/cancelled can stop it.
func (s *Server) start(ctx context.Context, msg message) {
	ctx, cancel := context.WithCancel(ctx)
	key := string(msg.ID)
	s.mu.Lock()
	s.inflight[key] = cancel
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.inflight, key)
			s.mu.Unlock()
			cancel()
		}()
		s.write(s.run(ctx, msg))
	}()
}

func (s *Server) run(ctx context.Context, msg message) (resp response) {
	resp = response{JSONRPC: "2.0", ID: msg.ID}
	defer func() {
		if r := recover(); r != nil {
			resp.Result = nil
			resp.Error = &rpcError{Code: codeInternal, Message: fmt.Sprintf("internal error: %v", r)}
		}
	}()
	result, rerr := s.dispatch(ctx, msg)
	if rerr != nil {
		resp.Error = rerr
	} else {
		resp.Result = result
	}
	return resp
}

func (s *Server) dispatch(ctx context.Context, msg message) (any, *rpcError) {
	switch msg.Method {
	case "initialize":
		return s.initialize(msg.Params), nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return s.listTools(), nil
	case "tools/call":
		return s.callTool(ctx, msg.Params)
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found: " + msg.Method}
	}
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type initializeResult struct {
	ProtocolVersion string `json:"protocolVersion"`
	Capabilities    struct {
		Tools struct{} `json:"tools"`
	} `json:"capabilities"`
	ServerInfo serverInfo `json:"serverInfo"`
}

func (s *Server) initialize(params json.RawMessage) initializeResult {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &p)
	version := p.ProtocolVersion
	if !knownVersions[version] {
		version = protocolVersion
	}
	var r initializeResult
	r.ProtocolVersion = version
	r.ServerInfo = serverInfo{Name: s.name, Version: s.version}
	return r
}

// dirSchema is the input schema every tool advertises.
var dirSchema = map[string]any{
	"type":                 "object",
	"additionalProperties": false,
	"required":             []string{"dir"},
	"properties": map[string]any{
		"dir": map[string]any{
			"type":        "string",
			"description": "project directory, inside the server root; relative paths resolve against the root",
		},
	},
}

type toolInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"inputSchema"`
}

func (s *Server) listTools() any {
	tools := make([]toolInfo, 0, len(s.tools))
	for _, t := range s.tools {
		tools = append(tools, toolInfo{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: dirSchema,
		})
	}
	return map[string]any{"tools": tools}
}

type contentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callResult struct {
	Content           []contentItem `json:"content"`
	StructuredContent any           `json:"structuredContent,omitempty"`
	IsError           bool          `json:"isError,omitempty"`
}

func errorResult(err error) callResult {
	return callResult{
		Content: []contentItem{{Type: "text", Text: err.Error()}},
		IsError: true,
	}
}

func (s *Server) callTool(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return nil, &rpcError{Code: codeInvalidParams, Message: "tools/call requires a tool name"}
	}
	t, ok := s.byName[p.Name]
	if !ok {
		return nil, &rpcError{Code: codeInvalidParams, Message: "unknown tool: " + p.Name}
	}
	var args struct {
		Dir string `json:"dir"`
	}
	if err := json.Unmarshal(p.Arguments, &args); err != nil || args.Dir == "" {
		return nil, &rpcError{Code: codeInvalidParams, Message: p.Name + ` requires a "dir" string argument`}
	}
	dir, err := s.resolveDir(args.Dir)
	if err != nil {
		return errorResult(err), nil
	}
	unlock := s.dirLock(dir)
	defer unlock()
	if err := ctx.Err(); err != nil {
		return errorResult(err), nil
	}
	res, err := t.Run(ctx, dir, p.Arguments)
	if err != nil {
		return errorResult(err), nil
	}
	out := callResult{Content: []contentItem{{Type: "text", Text: res.Text}}}
	if res.Structured != nil {
		out.StructuredContent = res.Structured
	}
	return out, nil
}

// notify handles a notification. Anything that is not a cancellation
// — including notifications/initialized — needs no action.
func (s *Server) notify(msg message) {
	if msg.Method != "notifications/cancelled" {
		return
	}
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if err := json.Unmarshal(msg.Params, &p); err != nil || len(p.RequestID) == 0 {
		return
	}
	s.mu.Lock()
	if cancel, ok := s.inflight[string(p.RequestID)]; ok {
		cancel()
	}
	s.mu.Unlock()
}

// resolveDir checks dir against the root. Relative paths resolve
// against the root, symlinks are resolved so a linked path cannot
// escape, and a dir that does not exist is refused — tools must never
// create their target.
func (s *Server) resolveDir(dir string) (string, error) {
	arg := dir
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(s.root, dir)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(dir))
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(resolved); err != nil || !info.IsDir() {
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("dir %q is not a directory", arg)
	}
	rel, err := filepath.Rel(s.root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("dir %q is outside the server root", arg)
	}
	return resolved, nil
}

// dirLock serializes tool calls on the same resolved directory so
// parallel requests cannot race on .redgreen state.
func (s *Server) dirLock(dir string) func() {
	s.mu.Lock()
	l, ok := s.locks[dir]
	if !ok {
		l = &sync.Mutex{}
		s.locks[dir] = l
	}
	s.mu.Unlock()
	l.Lock()
	return l.Unlock
}

func (s *Server) write(resp response) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	s.mu.Lock()
	if s.out != nil {
		_, _ = s.out.Write(append(data, '\n'))
	}
	s.mu.Unlock()
}

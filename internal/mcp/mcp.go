// Package mcp is the optional Tier 1 driver surface. It exposes a tight,
// stdio JSON-RPC tool set; agents are candidate producers only and never gain
// shell access, PR credentials or match credit through this package.
package mcp

import (
	"encoding/json"
	"strings"
)

// Backend implements the small tool set exposed to an agent.
type Backend interface {
	Call(name string, args map[string]any) (map[string]any, error)
}

var allowedTools = []string{
	"list_projects", "read_manifest", "get_metrics", "recall_prior",
	"claim_job", "submit_candidate", "check_status",
	"status", "list_bands", "claim", "packet", "submit", "giveup",
}

var sensitiveKeys = map[string]bool{
	"token": true, "pat": true, "secret": true, "password": true,
	"authorization": true, "api_key": true, "apikey": true,
	"seed": true, "private_key": true, "submission_key": true,
}

// Server handles one JSON-RPC request per line.
type Server struct {
	backend Backend
	maxOut  int
}

// New creates a server with a hard cap on response size.
func New(backend Backend, maxOutputBytes int) *Server {
	if maxOutputBytes <= 0 {
		maxOutputBytes = 64 * 1024
	}
	return &Server{backend: backend, maxOut: maxOutputBytes}
}

type rpcRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params"`
}

type rpcResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  any    `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// HandleLine parses and answers one request. It never panics on hostile input.
func (s *Server) HandleLine(line string) string {
	var req rpcRequest
	if err := json.Unmarshal([]byte(line), &req); err != nil {
		return errorResponse(nil, -32700, "parse error")
	}
	if req.Method == "tools/list" {
		tools := make([]map[string]any, 0, len(allowedTools))
		for _, name := range allowedTools {
			tools = append(tools, map[string]any{
				"name":        name,
				"description": "Reddington read/drive tool; no shell, no credentials, no match credit.",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
			})
		}
		return successResponse(req.ID, map[string]any{"tools": tools})
	}
	if req.Method != "tools/call" {
		return errorResponse(req.ID, -32601, "method not found")
	}
	name, _ := req.Params["name"].(string)
	if !isAllowed(name) || s.backend == nil {
		return errorResponse(req.ID, -32601, "unknown or forbidden tool")
	}
	args, _ := req.Params["arguments"].(map[string]any)
	result, err := s.backend.Call(name, scrub(args))
	if err != nil {
		return errorResponse(req.ID, -32000, err.Error())
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return errorResponse(req.ID, -32602, "result not serialisable")
	}
	if len(encoded) > s.maxOut {
		return successResponse(req.ID, map[string]any{
			"truncated": true,
			"preview":   string(encoded[:s.maxOut]),
		})
	}
	return successResponse(req.ID, result)
}

// Run reads newline-delimited requests until EOF.
func (s *Server) Run(in <-chan string, out chan<- string) {
	for line := range in {
		out <- s.HandleLine(line)
	}
}

func isAllowed(name string) bool {
	for _, allowed := range allowedTools {
		if name == allowed {
			return true
		}
	}
	return false
}

func scrub(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		if sensitiveKeys[strings.ToLower(k)] {
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			v = scrub(nested)
		}
		out[k] = v
	}
	return out
}

func successResponse(id any, result any) string {
	b, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Result: result})
	return string(b)
}

func errorResponse(id any, code int, message string) string {
	e := &struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{Code: code, Message: message}
	b, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Error: e})
	return string(b)
}

package pgbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	// VirtualHost is the permanently reserved virtual MCP host for named PG operations.
	VirtualHost = "pg.scro.agent"
	// MaxMCPRequestBytes bounds incoming JSON-RPC 2.0 Streamable HTTP bodies.
	MaxMCPRequestBytes = 64 << 10
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcErrorBody   `json:"error,omitempty"`
}

type rpcErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type initResult struct {
	ProtocolVersion string           `json:"protocolVersion"`
	Capabilities    initCapabilities `json:"capabilities"`
	ServerInfo      initServerInfo   `json:"serverInfo"`
}

type initCapabilities struct {
	Tools initToolsCap `json:"tools"`
}

type initToolsCap struct {
	ListChanged bool `json:"listChanged"`
}

type initServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type toolPropSchema struct {
	Type      string `json:"type"`
	Minimum   *int64 `json:"minimum,omitempty"`
	Maximum   *int64 `json:"maximum,omitempty"`
	MinLength *int   `json:"minLength,omitempty"`
	MaxLength *int   `json:"maxLength,omitempty"`
}

type toolInputSchema struct {
	Type                 string                    `json:"type"`
	Properties           map[string]toolPropSchema `json:"properties"`
	Required             []string                  `json:"required"`
	AdditionalProperties bool                      `json:"additionalProperties"`
}

type toolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema toolInputSchema `json:"inputSchema"`
}

type toolsListResult struct {
	Tools []toolDefinition `json:"tools"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpCallResult struct {
	IsError           bool             `json:"isError"`
	StructuredContent json.RawMessage  `json:"structuredContent,omitempty"`
	Content           []mcpTextContent `json:"content"`
}

// ServeHTTP handles Streamable HTTP JSON-RPC 2.0 calls to /mcp/<target_id>.
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request, caller CallerContext) {
	if !strings.HasPrefix(r.URL.Path, "/mcp/") {
		writeRPCError(w, http.StatusNotFound, nil, -32601, "scro: [SCRO_PG_INVALID_REQUEST] unknown path on pg.scro.agent")
		return
	}
	targetID := strings.TrimPrefix(r.URL.Path, "/mcp/")
	if targetID == "" || strings.Contains(targetID, "/") {
		writeRPCError(w, http.StatusBadRequest, nil, -32600, "scro: [SCRO_PG_INVALID_REQUEST] invalid target path")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeRPCError(w, http.StatusMethodNotAllowed, nil, -32600, "scro: [SCRO_PG_INVALID_REQUEST] POST required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxMCPRequestBytes+1))
	if err != nil || len(body) > MaxMCPRequestBytes {
		writeRPCError(w, http.StatusRequestEntityTooLarge, nil, -32600, "scro: [SCRO_PG_INVALID_REQUEST] request exceeds 64 KiB")
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "scro: [SCRO_PG_INVALID_REQUEST] single JSON-RPC 2.0 object required")
		return
	}
	// Reject duplicate keys at any depth using RFC 8785 canonicalizer.
	canon, err := webauthn.CanonicalObject(trimmed)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "scro: [SCRO_PG_INVALID_REQUEST] malformed JSON or duplicate keys")
		return
	}
	var req rpcRequest
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		writeRPCError(w, http.StatusBadRequest, nil, -32600, "scro: [SCRO_PG_INVALID_REQUEST] invalid JSON-RPC 2.0 request")
		return
	}

	switch {
	case req.Method == "initialize":
		raw, _ := json.Marshal(initResult{
			ProtocolVersion: "2025-11-25",
			Capabilities:    initCapabilities{Tools: initToolsCap{ListChanged: false}},
			ServerInfo:      initServerInfo{Name: "scro-pg-broker", Version: "1.0.0"},
		})
		writeRPCResult(w, req.ID, raw)
	case req.Method == "ping":
		writeRPCResult(w, req.ID, json.RawMessage("{}"))
	case strings.HasPrefix(req.Method, "notifications/"):
		w.WriteHeader(http.StatusAccepted)
	case req.Method == "tools/list":
		b.handleToolsList(w, caller, targetID, req.ID)
	case req.Method == "tools/call":
		b.handleToolsCall(r.Context(), w, caller, targetID, req.ID, req.Params)
	default:
		writeRPCError(w, http.StatusForbidden, req.ID, -32601, "scro: [SCRO_PG_INVALID_REQUEST] unsupported MCP method")
	}
}

func (b *Broker) handleToolsList(w http.ResponseWriter, caller CallerContext, targetID string, id json.RawMessage) {
	if !b.opts.Vault.Unlocked() {
		writeRPCError(w, http.StatusServiceUnavailable, id, -32001, "scro: [SCRO_PG_UNAVAILABLE] vault is locked")
		return
	}
	target, ok := b.opts.Store.PGTarget(targetID)
	if !ok {
		writeRPCError(w, http.StatusNotFound, id, -32001, "scro: [SCRO_PG_PERMISSION_DENIED] unknown PostgreSQL target")
		return
	}
	tools := make([]toolDefinition, 0, len(target.Operations))
	for _, op := range target.Operations {
		needCred := target.Principals.ReadCredentialID
		if op.Kind == store.PGOpMutation {
			needCred = target.Principals.ExecCredentialID
		}
		if !slices.Contains(caller.AllowedCreds, needCred) {
			continue
		}
		props := make(map[string]toolPropSchema, len(op.InputSchema.Fields))
		required := make([]string, 0, len(op.InputSchema.Fields))
		for _, f := range op.InputSchema.Fields {
			var prop toolPropSchema
			switch f.Type {
			case "int64", "int32":
				prop = toolPropSchema{Type: "integer", Minimum: f.Min, Maximum: f.Max}
			case "bool":
				prop = toolPropSchema{Type: "boolean"}
			default:
				prop = toolPropSchema{Type: "string", MinLength: f.MinLen, MaxLength: f.MaxLen}
			}
			props[f.Name] = prop
			if !f.OptionalClientToken {
				required = append(required, f.Name)
			}
		}
		tools = append(tools, toolDefinition{
			Name:        op.MCPToolName,
			Description: op.Description,
			InputSchema: toolInputSchema{
				Type:                 "object",
				Properties:           props,
				Required:             required,
				AdditionalProperties: false,
			},
		})
	}
	raw, _ := json.Marshal(toolsListResult{Tools: tools})
	writeRPCResult(w, id, raw)
}

func (b *Broker) handleToolsCall(ctx context.Context, w http.ResponseWriter, caller CallerContext, targetID string, id, rawParams json.RawMessage) {
	if len(bytes.TrimSpace(rawParams)) == 0 {
		writeRPCError(w, http.StatusBadRequest, id, -32602, "scro: [SCRO_PG_INVALID_REQUEST] missing params")
		return
	}
	var params rpcCallParams
	dec := json.NewDecoder(bytes.NewReader(rawParams))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&params); err != nil || params.Name == "" {
		writeRPCError(w, http.StatusBadRequest, id, -32602, "scro: [SCRO_PG_INVALID_REQUEST] missing tool name")
		return
	}
	res := b.CallTool(ctx, caller, targetID, params.Name, params.Arguments)
	if res.Refusal != nil {
		if res.PendingApproval {
			if res.ApprovalID != "" {
				w.Header().Set("Scro-Approval-Id", res.ApprovalID)
			}
			if res.ApprovalURL != "" {
				w.Header().Set("Scro-Approval-Url", res.ApprovalURL)
			}
		}
		raw, _ := json.Marshal(mcpCallResult{
			IsError: true,
			Content: []mcpTextContent{{Type: "text", Text: res.Refusal.Error()}},
		})
		writeRPCResult(w, id, raw)
		return
	}
	raw, _ := json.Marshal(mcpCallResult{
		IsError:           false,
		StructuredContent: res.Structured,
		Content:           []mcpTextContent{{Type: "text", Text: string(res.Structured)}},
	})
	writeRPCResult(w, id, raw)
}

func normalizeRPCID(id json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	return trimmed
}

func writeRPCResult(w http.ResponseWriter, id, result json.RawMessage) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      normalizeRPCID(id),
		Result:  result,
	})
}

func writeRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      normalizeRPCID(id),
		Error:   &rpcErrorBody{Code: code, Message: msg},
	})
}

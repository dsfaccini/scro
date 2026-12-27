package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gate"
)

// createdPeekBytes is how much of a create's answer the proxy process reads
// to find the created id.
const createdPeekBytes = 64 << 10

// createdReportTimeout bounds the report of a create's outcome.
const createdReportTimeout = 5 * time.Second

// createdID reads the id at path in a service's answer. It returns false for
// an answer that is not one JSON object, that says it failed (a non-empty
// `errors`, or a `success` other than true), or that holds no string or
// whole number there.
func createdID(body []byte, path []string) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root map[string]any
	if dec.Decode(&root) != nil || dec.Decode(new(any)) != io.EOF || len(path) == 0 {
		return "", false
	}
	switch errs := root["errors"].(type) {
	case nil:
	case []any:
		if len(errs) > 0 {
			return "", false
		}
	default:
		return "", false
	}
	if success, has := root["success"]; has && success != true {
		return "", false
	}
	var at any = root
	for _, name := range path {
		object, ok := at.(map[string]any)
		if !ok {
			return "", false
		}
		at = object[name]
	}
	switch id := at.(type) {
	case string:
		return id, id != ""
	case json.Number:
		if n, err := id.Int64(); err == nil && n > 0 {
			return id.String(), true
		}
	}
	return "", false
}

// reportCreated tells the gate process what an approved create made, before
// the agent reads the answer: the id at path, and nothing else of the answer,
// which can hold a secret. It leaves resp.Body whole for the agent.
func (p *Proxy) reportCreated(ctx context.Context, requestID string, path []string, resp *http.Response) {
	outcome := gate.CreateOutcome{RequestID: requestID, Status: resp.StatusCode}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		orig := resp.Body
		peek, err := io.ReadAll(io.LimitReader(orig, createdPeekBytes+1))
		resp.Body = restoredBody{Reader: io.MultiReader(bytes.NewReader(peek), orig), Closer: orig}
		id, ok := "", false
		if err == nil && len(peek) <= createdPeekBytes {
			id, ok = createdID(peek, path)
		}
		outcome.ResourceID, outcome.Ambiguous = id, !ok
	}
	p.sendCreated(ctx, outcome)
}

// reportNotCreated tells the gate process that no answer to a create can say
// what it made.
func (p *Proxy) reportNotCreated(ctx context.Context, requestID string, status int) {
	p.sendCreated(ctx, gate.CreateOutcome{RequestID: requestID, Status: status, Ambiguous: true})
}

func (p *Proxy) sendCreated(ctx context.Context, outcome gate.CreateOutcome) {
	// The agent's connection may close before the outcome finishes posting;
	// keep the report alive up to createdReportTimeout so the gate does not
	// leave a pending row behind.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), createdReportTimeout)
	defer cancel()
	if err := p.gate.ReportCreateOutcome(ctx, outcome); err != nil && p.log != nil {
		p.log.Warn("create outcome report failed", "request_id", outcome.RequestID, "error", err)
	}
}

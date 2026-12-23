package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/pgbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// PGBroker serves Streamable HTTP MCP traffic on pg.scro.agent.
// *pgbroker.Broker implements it.
type PGBroker interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request, caller pgbroker.CallerContext)
}

func (p *Proxy) checkPGStillAllowed(s *session, credID string) error {
	tokNow, tokErr := p.verifiedToken(s)
	if tokErr != nil {
		return tokErr
	}
	if !effectiveToken(tokNow, s.allowedCredIDs).MayUse(credID) {
		return errors.New("credential not permitted for token")
	}
	if f := p.blockFault(s, tokNow); f != nil {
		return errors.New(f.msg)
	}
	return nil
}

func (p *Proxy) servePG(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	if p.cfg.PGBroker == nil {
		p.logRequest(l, "pg", http.StatusServiceUnavailable, "pg broker disabled")
		writeIntakeJSON(bw, req, http.StatusServiceUnavailable, map[string]string{
			"error":   "SCRO_PG_UNAVAILABLE",
			"message": "scro: [SCRO_PG_UNAVAILABLE] pg broker is disabled (SCRO_PROXY_PG_BROKER=off)",
		}, false)
		return false
	}
	if !p.cfg.Vault.Unlocked() {
		p.logRequest(l, "pg", http.StatusServiceUnavailable, "vault locked")
		writeIntakeJSON(bw, req, http.StatusServiceUnavailable, map[string]string{
			"error":   "SCRO_PG_UNAVAILABLE",
			"message": "scro: [SCRO_PG_UNAVAILABLE] vault is locked",
		}, false)
		return false
	}
	if f := p.blockFault(s, tok); f != nil {
		return p.rejectFault(bw, req, s, *f, &l)
	}
	agentAddr := ""
	if s.addr.IsValid() {
		agentAddr = s.addr.Unmap().String()
	}
	caller := pgbroker.CallerContext{
		AgentID:           tok.CanonicalAgentID(),
		TokenID:           tok.ID,
		InstanceID:        s.instanceID,
		DisplayHint:       s.displayHint,
		AgentAddr:         agentAddr,
		SessionGeneration: 1,
		AllowedCreds:      slices.Clone(effectiveToken(tok, s.allowedCredIDs).Credentials),
		IsSubsession:      s.isSubsession,
		Ephemeral:         s.ephemeral,
		CheckStillAllowed: func(credID string) error {
			return p.checkPGStillAllowed(s, credID)
		},
	}
	rec := httptest.NewRecorder()
	p.cfg.PGBroker.ServeHTTP(rec, req.WithContext(ctx), caller)
	res := rec.Result()
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	out := &http.Response{
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		StatusCode:    res.StatusCode,
		Header:        res.Header.Clone(),
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
	}
	out.Header.Set("Connection", "close")
	_ = out.Write(bw)
	_ = bw.Flush()
	p.logRequest(l, "pg", res.StatusCode, "pg broker")
	return false
}

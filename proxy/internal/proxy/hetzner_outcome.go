package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gate"
)

const hetznerCreatePeekBytes = 64 << 10

// reportHetznerCreate peeks up to 64 KiB of an upstream `POST /v1/servers`
// response (restoring resp.Body untouched for the client) and reports the
// observed server id or an ambiguous outcome to the gate before the response
// is returned to the caller.
func (p *Proxy) reportHetznerCreate(ctx context.Context, requestID string, resp *http.Response) {
	outcome := gate.HetznerCreateOutcome{
		RequestID: requestID,
		Status:    resp.StatusCode,
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		outcome.Ambiguous = resp.StatusCode >= 500
		p.sendHetznerOutcome(ctx, outcome)
		return
	}
	orig := resp.Body
	peek, err := io.ReadAll(io.LimitReader(orig, hetznerCreatePeekBytes+1))
	resp.Body = restoredBody{Reader: io.MultiReader(bytes.NewReader(peek), orig), Closer: orig}
	if err != nil || len(peek) > hetznerCreatePeekBytes {
		outcome.Ambiguous = true
		p.sendHetznerOutcome(ctx, outcome)
		return
	}
	var payload struct {
		Server struct {
			ID         int64  `json:"id"`
			Name       string `json:"name"`
			ServerType struct {
				Name string `json:"name"`
			} `json:"server_type"`
			Location struct {
				Name string `json:"name"`
			} `json:"location"`
			Datacenter struct {
				Name     string `json:"name"`
				Location struct {
					Name string `json:"name"`
				} `json:"location"`
			} `json:"datacenter"`
		} `json:"server"`
	}
	if json.Unmarshal(peek, &payload) != nil || payload.Server.ID <= 0 {
		outcome.Ambiguous = true
		p.sendHetznerOutcome(ctx, outcome)
		return
	}
	outcome.ServerID = strconv.FormatInt(payload.Server.ID, 10)
	outcome.ServerName = payload.Server.Name
	outcome.ServerType = payload.Server.ServerType.Name
	if payload.Server.Location.Name != "" {
		outcome.Location = payload.Server.Location.Name
	} else if payload.Server.Datacenter.Location.Name != "" {
		outcome.Location = payload.Server.Datacenter.Location.Name
	}
	outcome.Datacenter = payload.Server.Datacenter.Name
	p.sendHetznerOutcome(ctx, outcome)
}

func (p *Proxy) sendHetznerOutcome(ctx context.Context, outcome gate.HetznerCreateOutcome) {
	reportCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := p.gate.ReportHetznerCreateOutcome(reportCtx, outcome); err != nil && p.log != nil {
		p.log.Warn("hetzner create outcome report failed", "request_id", outcome.RequestID, "error", err)
	}
}

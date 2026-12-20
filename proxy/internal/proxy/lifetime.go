package proxy

import (
	"errors"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/e2b"
	"github.com/dsfaccini/scro/proxy/internal/lifetimecap"
	"github.com/dsfaccini/scro/proxy/internal/sipcall"
)

// lifetimeCapMessage returns the lifetime cap refusal's message for req, a
// request on the capped route r with body, and a reason for the log that
// holds no value of the request; or "" when the lifetime it asks for fits
// the cap (docs/design/websocket.md §8.1). The provider must find the
// lifetime nowhere the check did not read: so no query string, a body in
// application/json, and no Content-Encoding.
func lifetimeCapMessage(req *http.Request, r lifetimecap.Route, body []byte) (string, string) {
	fill := func(reason string, n int64) string {
		return "scro: " + strings.NewReplacer(
			"{route}", req.Method+" "+pathOnly(req.RequestURI),
			"{field}", strings.Join(r.Field[:], "."),
			"{cap}", strconv.FormatInt(r.Cap, 10),
			"{n}", strconv.FormatInt(n, 10),
		).Replace(reason)
	}
	if strings.Contains(req.RequestURI, "?") {
		return fill(lifetimeCapQuery, 0), "lifetime cap: a query string"
	}
	if !jsonContentType(req.Header.Values("Content-Type"), len(body) > 0) {
		return fill(lifetimeCapType, 0), "lifetime cap: a Content-Type other than application/json"
	}
	err := r.Check(req.Header.Values("Content-Encoding"), body)
	if err == nil {
		return "", ""
	}
	var e *lifetimecap.Error
	if !errors.As(err, &e) {
		return fill(lifetimeCapReasons[lifetimecap.RefNotObject], 0), "lifetime cap: the body does not parse"
	}
	why := "lifetime cap: " + (&lifetimecap.Error{Refusal: e.Refusal}).Error()
	if e.Refusal == lifetimecap.RefTooLong && e.Seconds != 0 {
		return fill(refusals[refLifetimeCap].reason, e.Seconds), why
	}
	reason, ok := lifetimeCapReasons[e.Refusal]
	if !ok {
		reason = lifetimeCapReasons[lifetimecap.RefNotObject]
	}
	return fill(reason, 0), why
}

// sipCallMessage returns the SIP call refusal's message for req, a request on
// the route r of internal/sipcall with body, and a reason for the log that
// holds no value of the request; or "" when it places no phone call over SIP.
// As for the lifetime cap, the provider must find the transport nowhere the
// check did not read.
func sipCallMessage(req *http.Request, r sipcall.Route, body []byte) (string, string) {
	fill := func(reason string) string {
		return "scro: " + strings.ReplaceAll(reason, "{route}", req.Method+" "+pathOnly(req.RequestURI))
	}
	if strings.Contains(req.RequestURI, "?") {
		return fill(sipCallQuery), "SIP call: a query string"
	}
	if !jsonContentType(req.Header.Values("Content-Type"), len(body) > 0) {
		return fill(sipCallType), "SIP call: a Content-Type other than application/json"
	}
	err := r.Check(req.Header.Values("Content-Encoding"), body)
	if err == nil {
		return "", ""
	}
	e, ok := errors.AsType[*sipcall.Error](err)
	if !ok {
		return fill(sipCallReasons[sipcall.RefNotObject]), "SIP call: the body does not parse"
	}
	if e.Refusal == sipcall.RefSIP {
		return fill(refusals[refSIPCall].reason), e.Error()
	}
	reason, ok := sipCallReasons[e.Refusal]
	if !ok {
		reason = sipCallReasons[sipcall.RefNotObject]
	}
	return fill(reason), e.Error()
}

// e2bCreateMessage returns the E2B sandbox-create refusal's message for req,
// a request on a route of internal/e2b with body, and a reason for the log
// that holds no value of the request; or "" when it enables none of iam,
// network.rules or network.egressProxy.
func e2bCreateMessage(req *http.Request, r e2b.Route, body []byte) (string, string) {
	fill := func(reason string) string {
		return "scro: " + strings.ReplaceAll(reason, "{route}", req.Method+" "+pathOnly(req.RequestURI))
	}
	if strings.Contains(req.RequestURI, "?") {
		return fill(e2bCreateQuery), "e2b sandbox create: a query string"
	}
	if !jsonContentType(req.Header.Values("Content-Type"), len(body) > 0) {
		return fill(e2bCreateType), "e2b sandbox create: a Content-Type other than application/json"
	}
	err := r.Check(req.Header.Values("Content-Encoding"), body)
	if err == nil {
		return "", ""
	}
	e, ok := errors.AsType[*e2b.Error](err)
	if !ok {
		return fill(e2bCreateReasons[e2b.RefNotObject]), "e2b sandbox create: the body does not parse"
	}
	reason, ok := e2bCreateReasons[e.Refusal]
	if !ok {
		reason = refusals[refE2BSandboxCreate].reason
	}
	return fill(reason), e.Error()
}

// jsonContentType reports whether vals, a request's Content-Type values, name
// application/json in UTF-8, or are absent from a request with no body.
func jsonContentType(vals []string, hasBody bool) bool {
	if len(vals) == 0 {
		return !hasBody
	}
	if len(vals) != 1 {
		return false
	}
	t, params, err := mime.ParseMediaType(vals[0])
	if cs, ok := params["charset"]; ok && !strings.EqualFold(cs, "utf-8") {
		return false
	}
	return err == nil && t == "application/json"
}

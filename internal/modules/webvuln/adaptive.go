package webvuln

import (
	"context"
	"net/url"
	"sync"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

type scanStateKey struct{}

// ScanState holds cross-scanner intelligence gathered during a run. Scanners
// read WAF/tech hints and write confirmed vuln classes so later phases adapt.
type ScanState struct {
	mu sync.RWMutex

	WAFVendor   string
	WAFBlocking bool
	Tech        []string
	Encodings   []string // auto-selected when WAF blocks

	// ConfirmedClasses tracks vuln types found mid-scan for adaptive boosting.
	ConfirmedClasses map[string]bool
}

// withScanState attaches scan intelligence to a context.
func withScanState(ctx context.Context, s *ScanState) context.Context {
	return context.WithValue(ctx, scanStateKey{}, s)
}

// scanStateFrom returns the scan state from context, or nil.
func scanStateFrom(ctx context.Context) *ScanState {
	s, _ := ctx.Value(scanStateKey{}).(*ScanState)
	return s
}

func (s *ScanState) noteClass(class string) {
	if s == nil || class == "" {
		return
	}
	s.mu.Lock()
	if s.ConfirmedClasses == nil {
		s.ConfirmedClasses = map[string]bool{}
	}
	s.ConfirmedClasses[class] = true
	s.mu.Unlock()
}

func (s *ScanState) encodings() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.Encodings...)
}

func (s *ScanState) confirmedClasses() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for c := range s.ConfirmedClasses {
		out = append(out, c)
	}
	return out
}

// bootstrapScan fingerprints WAF and stack before the main scanner wave.
func bootstrapScan(ctx context.Context, endpoints []string) *ScanState {
	state := &ScanState{ConfirmedClasses: map[string]bool{}}
	hosts := distinctHosts(endpoints)
	if len(hosts) == 0 {
		return state
	}

	host := hosts[0]
	baseline := wvReq(ctx, "GET", host, "", "")
	probe := wvReq(ctx, "GET", host+wafProbe, "", "")
	vendor := identifyWAF(baseline, probe)
	blocking := false
	if probe != nil {
		switch probe.Status {
		case 403, 406, 419, 429, 501, 999:
			if baseline == nil || baseline.Status < 400 {
				blocking = true
			}
		}
	}
	state.WAFVendor = vendor
	state.WAFBlocking = blocking
	if blocking {
		state.Encodings = []string{"url", "double-url", "base64"}
		logger.Info("webvuln: adaptive — WAF blocking (%s), auto-enabling payload encodings", vendor)
	}

	if baseline != nil {
		tech, waf, _ := respTech(baseline)
		state.Tech = tech
		if waf != "" && state.WAFVendor == "" {
			state.WAFVendor = waf
		}
	}
	return state
}

// encodedPayloadVariants returns payload + encoding variants when WAF is blocking.
func encodedPayloadVariants(ctx context.Context, payloads []string) []string {
	state := scanStateFrom(ctx)
	if state == nil {
		return payloads
	}
	encs := state.encodings()
	if len(encs) == 0 {
		return payloads
	}
	return expandEncodings(payloads, encs)
}

// noteFindingClass records a confirmed vuln class for adaptive follow-up.
func noteFindingClass(ctx context.Context, findingType string) {
	scanStateFrom(ctx).noteClass(findingType)
}

// adaptiveBoost runs a focused second pass when early findings suggest a
// backend-wide vulnerability class (e.g. SQLi on one endpoint → probe all).
func adaptiveBoost(ctx context.Context, state *ScanState, endpoints []string, existing []types.Finding) []types.Finding {
	if state == nil {
		return nil
	}
	classes := state.confirmedClasses()
	if len(classes) == 0 {
		// Harvest classes from first-pass findings
		for _, f := range existing {
			state.noteClass(f.Type)
		}
		classes = state.confirmedClasses()
	}
	if len(classes) == 0 {
		return nil
	}

	// Endpoints not already flagged for each class
	flagged := map[string]map[string]bool{}
	for _, f := range existing {
		if flagged[f.Type] == nil {
			flagged[f.Type] = map[string]bool{}
		}
		flagged[f.Type][f.Value] = true
	}

	var out []types.Finding
	for _, class := range classes {
		switch class {
		case "sqli":
			out = append(out, boostSQLi(ctx, endpoints, flagged["sqli"])...)
		case "xss":
			out = append(out, boostXSS(ctx, endpoints, flagged["xss"])...)
		case "ssti":
			out = append(out, boostSSTI(ctx, endpoints, flagged["ssti"])...)
		case "ssrf":
			out = append(out, boostSSRF(ctx, endpoints, flagged["ssrf"])...)
		}
	}
	if len(out) > 0 {
		logger.Info("webvuln: adaptive boost added %d findings across %d classes", len(out), len(classes))
	}
	return out
}

func unflaggedEndpoints(endpoints []string, skip map[string]bool) []string {
	var out []string
	for _, ep := range endpoints {
		if !skip[ep] {
			out = append(out, ep)
		}
	}
	return out
}

func endpointHasSemanticMatch(ep, vulnClass string) bool {
	u, err := url.Parse(ep)
	if err != nil {
		return true
	}
	for _, p := range injectionPoints(u) {
		if paramMatchesClass(p.Name, vulnClass) {
			return true
		}
	}
	return false
}

func boostSQLi(ctx context.Context, endpoints []string, skip map[string]bool) []types.Finding {
	eps := unflaggedEndpoints(endpoints, skip)
	var relevant []string
	for _, ep := range eps {
		if endpointHasSemanticMatch(ep, "sqli") {
			relevant = append(relevant, ep)
		}
	}
	if len(relevant) == 0 {
		relevant = eps
	}
	if len(relevant) > 20 {
		relevant = relevant[:20]
	}
	return NewSQLiScanner().Scan(ctx, relevant)
}

func boostXSS(ctx context.Context, endpoints []string, skip map[string]bool) []types.Finding {
	eps := unflaggedEndpoints(endpoints, skip)
	if len(eps) > 15 {
		eps = eps[:15]
	}
	return NewXSSScanner().Scan(ctx, eps)
}

func boostSSTI(ctx context.Context, endpoints []string, skip map[string]bool) []types.Finding {
	var relevant []string
	for _, ep := range unflaggedEndpoints(endpoints, skip) {
		if endpointHasSemanticMatch(ep, "ssti") {
			relevant = append(relevant, ep)
		}
	}
	if len(relevant) == 0 {
		return nil
	}
	return NewSSTIScanner().Scan(ctx, relevant)
}

func boostSSRF(ctx context.Context, endpoints []string, skip map[string]bool) []types.Finding {
	var relevant []string
	for _, ep := range unflaggedEndpoints(endpoints, skip) {
		if endpointHasSemanticMatch(ep, "ssrf") {
			relevant = append(relevant, ep)
		}
	}
	if len(relevant) == 0 {
		return nil
	}
	return NewSSRFScanner().Scan(ctx, relevant)
}

// scanStateTech returns stack fingerprints from bootstrap for AI payload context.
func scanStateTech(ctx context.Context) []string {
	state := scanStateFrom(ctx)
	if state == nil {
		return nil
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	return append([]string(nil), state.Tech...)
}

// scanStateWAF returns detected WAF vendor from bootstrap.
func scanStateWAF(ctx context.Context) string {
	state := scanStateFrom(ctx)
	if state == nil {
		return ""
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.WAFVendor
}

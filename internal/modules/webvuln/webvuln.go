package webvuln

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// Scanner defines the interface for manual web vulnerability scanners
type Scanner interface {
	Name() string
	Scan(ctx context.Context, endpoints []string) []types.Finding
}

// Run executes all available manual vulnerability scanners against the given endpoints
func Run(ctx context.Context, jobID, target string, endpoints []string) types.ModuleResult {
	logger.ModuleStart("webvuln", target)
	start := time.Now()

	// Phase 0: bootstrap WAF/stack intel for adaptive payload selection
	state := bootstrapScan(ctx, endpoints)
	ctx = withScanState(ctx, state)

	scanners := []Scanner{
		NewSQLiScanner(),
		NewXSSScanner(),
		NewSSRFScanner(),
		NewCORSScanner(),
		NewLFIScanner(),
		NewOpenRedirectScanner(),
		NewSSTIScanner(),
		NewHostHeaderScanner(),
		NewIDORScanner(),
		NewCrossIDORScanner(nil), // cross-account IDOR (uses auth_a/b_cookie from opts if available)
		NewCmdInjectionScanner(),
		NewAcuMonitorScanner(),
		NewAuthScanner(),
		NewCVEScanner(),
		NewNoSQLiScanner(),
		NewXXEScanner(),
		NewGraphQLScanner(),
		NewJWTScanner(),
		NewDOMXSSScanner(),
		NewWAFScanner(),
		NewCSPScanner(),
		NewProtoPollutionScanner(),
		NewCSTIScanner(),
		NewMetafilesScanner(),
		NewInfoLeakScanner(),
		NewFingerprintScanner(),
		NewHTTPMethodsScanner(),
		NewSecHeaderScanner(),
		NewCookieScanner(),
		NewCrossDomainScanner(),
		NewVerboseErrorScanner(),
		NewLDAPXPathScanner(),
		NewSSIScanner(),
		NewFrameworkScanner(),
		NewCMSScanner(),
		NewExposureScanner(),
		NewSessionURLScanner(),
		NewCSRFScanner(),
		NewCacheScanner(),
		NewCRLFScanner(),
		NewTLSScanner(),
		NewRequestSmugglingScanner(),
		NewRaceScanner(), // race condition: last-byte sync burst
	}

	var allFindings []types.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	var doneCount int64
	total := len(scanners)

	for _, s := range scanners {
		wg.Add(1)
		go func(scanner Scanner) {
			defer wg.Done()
			st := time.Now()
			findings := scanner.Scan(ctx, endpoints)
			n := atomic.AddInt64(&doneCount, 1)
			logger.ScanStep("webvuln", scanner.Name(), int(n), total, len(findings), time.Since(st))
			mu.Lock()
			allFindings = append(allFindings, findings...)
			for _, f := range findings {
				noteFindingClass(ctx, f.Type)
			}
			mu.Unlock()
		}(s)
	}
	wg.Wait()

	// Phase 3: adaptive boost — re-probe unflagged endpoints for confirmed classes
	boosted := adaptiveBoost(ctx, state, endpoints, allFindings)
	allFindings = append(allFindings, boosted...)

	// Phase 4: exploit chain correlation
	chains := correlateChains(allFindings)
	allFindings = append(allFindings, chains...)

	// Phase 5: LLM reads verbose errors (enrichment only, no new findings)
	allFindings = analyzeResponses(ctx, allFindings)

	// Build persistent attack-surface graph snapshot (single meta finding)
	surfaceGraph := buildSurfaceGraph(endpoints, allFindings)
	allFindings = append(allFindings, types.Finding{
		Type:  "attack_surface",
		Value: target,
		Meta:  map[string]any{"graph": surfaceGraph},
	})

	// Tag every finding with OWASP and three-gate confidence
	for i := range allFindings {
		allFindings[i] = applyConfidenceGates(enrich(allFindings[i]))
	}

	logger.ModuleDone("webvuln", target, len(allFindings), time.Since(start))

	return types.ModuleResult{
		Module:   "webvuln",
		Target:   target,
		Findings: allFindings,
	}
}

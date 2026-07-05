package webvuln

import (
	"strings"

	"the_almighty/internal/types"
)

// Confidence levels for the three-gate model:
//   CONFIRMED         — gate 3: oracle/exploit proof (OOB callback, time delay, execution)
//   HIGH_CONFIDENCE   — gate 2: dynamic confirmation (error signature, boolean diff, reflection)
//   LOW_CONFIDENCE    — gate 1: static signal only (anomaly, heuristic, needs manual verify)
//   INFORMATIONAL     — recon/disclosure findings without exploit path

const (
	LevelConfirmed       = "CONFIRMED"
	LevelHighConfidence  = "HIGH_CONFIDENCE"
	LevelLowConfidence   = "LOW_CONFIDENCE"
	LevelInformational   = "INFORMATIONAL"
)

// applyConfidenceGates assigns the three-gate confidence level based on finding
// type and confirmation metadata. Scanners set raw signals; this layer unifies them.
func applyConfidenceGates(f types.Finding) types.Finding {
	if f.Meta == nil {
		f.Meta = map[string]any{}
	}
	if _, set := f.Meta["confidence_level"]; set {
		return f
	}

	level, gates := classifyGates(f)
	f.Meta["confidence_level"] = level
	f.Meta["gates_passed"] = gates

	// Backward-compatible confidence field
	switch level {
	case LevelConfirmed:
		f.Meta["confidence"] = "firm"
		f.Meta["verified"] = true
	case LevelHighConfidence:
		f.Meta["confidence"] = "firm"
		f.Meta["verified"] = true
	case LevelLowConfidence:
		f.Meta["confidence"] = "tentative"
		f.Meta["verified"] = false
	default:
		f.Meta["confidence"] = "tentative"
		f.Meta["verified"] = false
	}
	return f
}

func classifyGates(f types.Finding) (level string, gates []string) {
	gates = []string{}

	// Gate 1: static signal — every finding has at least this
	gates = append(gates, "signal")

	metaType, _ := f.Meta["type"].(string)
	hasOOB := f.Type == "blind_xss" || f.Type == "blind_rce" || metaType == "oob" ||
		f.MetaString("oob_callback") != ""
	isTimeBlind := strings.Contains(strings.ToLower(metaType), "time")
	isExecution := f.Type == "cmdi" || f.Type == "dom_xss" || f.Type == "proto_pollution" ||
		f.Type == "csti" || metaType == "output-based"
	isErrorOracle := f.Type == "sqli" && metaType == "error-based" ||
		f.Type == "nosqli" || f.Type == "xxe" || f.Type == "ssti"
	isReflection := f.Type == "xss" || f.MetaString("signal") == "reflected"
	isBoolean := metaType == "boolean-based-blind"
	isSmuggling := f.Type == "request_smuggling"
	isInfo := f.Type == "metafile" || f.Type == "info_leak" || f.Type == "server_fingerprint" ||
		f.Type == "waf_detected" || f.Type == "framework" || f.Type == "cms" ||
		f.Type == "attack_surface" || f.Type == "exploit_chain"

	// Gate 2: dynamic confirmation
	if isErrorOracle || isReflection || isBoolean || isSmuggling || f.Type == "lfi" ||
		f.Type == "ssrf" || f.Type == "open_redirect" || f.Type == "jwt_weakness" {
		gates = append(gates, "dynamic")
	}

	// Gate 3: independent oracle / proof
	if hasOOB || isTimeBlind || isExecution || f.Type == "request_smuggling" {
		gates = append(gates, "oracle")
	}

	switch {
	case len(gates) >= 3:
		return LevelConfirmed, gates
	case len(gates) >= 2:
		return LevelHighConfidence, gates
	case isInfo || f.Type == "custom_payload":
		return LevelInformational, gates
	default:
		return LevelLowConfidence, gates
	}
}

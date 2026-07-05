package sast

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"debug/dwarf"
	"debug/elf"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

// ─── govulncheck ─────────────────────────────────────────────────────────────

// VulncheckFinding is parsed from govulncheck -json output.
type VulncheckFinding struct {
	OSVID       string `json:"osv_id"`
	Summary     string `json:"summary"`
	Module      string `json:"module"`
	Found       string `json:"found_version"`
	Fixed       string `json:"fixed_version"`
	Description string `json:"description"`
}

// RunGovulncheck invokes govulncheck -json ./... in dir.
// Gracefully skips if binary not in PATH.
func RunGovulncheck(ctx context.Context, dir string) ([]VulncheckFinding, error) {
	binPath, err := exec.LookPath("govulncheck")
	if err != nil {
		logger.Warn("sast/govulncheck: binary not found in PATH — skipping")
		return nil, nil
	}

	cmd := exec.CommandContext(ctx, binPath, "-json", "./...")
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		// govulncheck exits non-zero when vulns found — acceptable
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() > 3 {
			return nil, fmt.Errorf("govulncheck: %w: %s", err, stderr.String())
		}
	}

	// govulncheck -json emits newline-delimited JSON "messages"
	// Each message has a "finding" key when a vulnerability is found
	var findings []VulncheckFinding
	scanner := bufio.NewScanner(bytes.NewReader(stdout.Bytes()))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var msg map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			continue
		}
		rawFinding, ok := msg["finding"]
		if !ok {
			continue
		}
		// finding struct: {osv, trace}
		var finding struct {
			OSV struct {
				ID      string `json:"id"`
				Summary string `json:"summary"`
				Details string `json:"details"`
			} `json:"osv"`
			Modules []struct {
				Path         string `json:"path"`
				FoundVersion string `json:"found_version"`
				FixedVersion string `json:"fixed_version"`
			} `json:"modules"`
		}
		if err := json.Unmarshal(rawFinding, &finding); err != nil {
			continue
		}
		for _, mod := range finding.Modules {
			findings = append(findings, VulncheckFinding{
				OSVID:       finding.OSV.ID,
				Summary:     finding.OSV.Summary,
				Module:      mod.Path,
				Found:       mod.FoundVersion,
				Fixed:       mod.FixedVersion,
				Description: finding.OSV.Details,
			})
		}
	}
	logger.Info("sast/govulncheck: %d vulnerabilities in %s", len(findings), dir)
	return findings, nil
}

// GovulncheckScanner implements pipeline.Scanner.
type GovulncheckScanner struct {
	Dir string
}

func (s *GovulncheckScanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	findings, err := RunGovulncheck(ctx, s.Dir)
	if err != nil {
		return nil, fmt.Errorf("govulncheck: %w", err)
	}
	var out []pipeline.Finding
	for _, f := range findings {
		out = append(out, pipeline.MakeFinding(
			"sast", "vuln", f.Module, pipeline.SevHigh,
			fmt.Sprintf("[%s] %s", f.OSVID, f.Summary),
			fmt.Sprintf("Module: %s@%s → fix: %s", f.Module, f.Found, f.Fixed),
			pipeline.VulnFinding{
				OSVID:       f.OSVID,
				Module:      f.Module,
				Version:     f.Found,
				FixedAt:     f.Fixed,
				Description: f.Description,
			},
		))
	}
	return out, nil
}

// ─── Binary hardening (debug/elf + debug/buildinfo + debug/dwarf) ─────────────

// HardeningResult holds ELF security properties.
type HardeningResult struct {
	Binary      string   `json:"binary"`
	PIE         bool     `json:"pie"`
	RELRO       string   `json:"relro"` // "none", "partial", "full"
	NXStack     bool     `json:"nx_stack"`
	StackCanary bool     `json:"stack_canary"` // CGo only
	Stripped    bool     `json:"stripped"`
	GoVersion   string   `json:"go_version,omitempty"`
	MainModule  string   `json:"main_module,omitempty"`
	Deps        []string `json:"deps,omitempty"`
}

// CheckHardening reads ELF properties of a compiled binary.
func CheckHardening(binaryPath string) (*HardeningResult, error) {
	r := &HardeningResult{Binary: binaryPath}

	// ── debug/buildinfo ──────────────────────────────────────────────────────
	if info, err := buildinfo.ReadFile(binaryPath); err == nil {
		r.GoVersion = info.GoVersion
		r.MainModule = info.Main.Path
		for _, dep := range info.Deps {
			r.Deps = append(r.Deps, fmt.Sprintf("%s@%s", dep.Path, dep.Version))
		}
	}

	// ── debug/elf ────────────────────────────────────────────────────────────
	f, err := elf.Open(binaryPath)
	if err != nil {
		return r, fmt.Errorf("hardening: elf open: %w", err)
	}
	defer f.Close()

	// PIE: ET_DYN means position-independent executable
	r.PIE = f.Type == elf.ET_DYN

	// RELRO: PT_GNU_RELRO present = partial; + BIND_NOW = full
	hasRelro := false
	for _, prog := range f.Progs {
		if prog.Type == elf.PT_GNU_RELRO {
			hasRelro = true
		}
	}
	bindNow := false
	if ds := f.Section(".dynamic"); ds != nil {
		data, err := ds.Data()
		if err == nil {
			// Scan Dyn entries: DT_FLAGS (0x1e) with DF_BIND_NOW (0x8)
			ptrSize := 8
			if f.Class == elf.ELFCLASS32 {
				ptrSize = 4
			}
			for i := 0; i+2*ptrSize <= len(data); i += 2 * ptrSize {
				var tag uint64
				if ptrSize == 8 {
					tag = uint64(data[i]) | uint64(data[i+1])<<8 | uint64(data[i+2])<<16 |
						uint64(data[i+3])<<24 | uint64(data[i+4])<<32 | uint64(data[i+5])<<40 |
						uint64(data[i+6])<<48 | uint64(data[i+7])<<56
				} else {
					tag = uint64(data[i]) | uint64(data[i+1])<<8 | uint64(data[i+2])<<16 | uint64(data[i+3])<<24
				}
				if tag == 30 { // DT_FLAGS = 0x1e
					var val uint64
					j := i + ptrSize
					if ptrSize == 8 {
						val = uint64(data[j]) | uint64(data[j+1])<<8 | uint64(data[j+2])<<16 |
							uint64(data[j+3])<<24 | uint64(data[j+4])<<32 | uint64(data[j+5])<<40 |
							uint64(data[j+6])<<48 | uint64(data[j+7])<<56
					} else {
						val = uint64(data[j]) | uint64(data[j+1])<<8 | uint64(data[j+2])<<16 | uint64(data[j+3])<<24
					}
					if val&0x8 != 0 { // DF_BIND_NOW
						bindNow = true
					}
					break
				}
			}
		}
	}
	switch {
	case hasRelro && bindNow:
		r.RELRO = "full"
	case hasRelro:
		r.RELRO = "partial"
	default:
		r.RELRO = "none"
	}

	// NX Stack: PT_GNU_STACK without PF_X flag
	for _, prog := range f.Progs {
		if prog.Type == elf.PT_GNU_STACK {
			r.NXStack = prog.Flags&elf.PF_X == 0
		}
	}

	// Stack canary: CGo binaries have __stack_chk_fail
	// (pure Go binaries use morestack — this check is CGo-only)
	if syms, err := f.Symbols(); err == nil {
		for _, sym := range syms {
			if sym.Name == "__stack_chk_fail" {
				r.StackCanary = true
				break
			}
		}
	}

	// Stripped: no .symtab or .debug_info section
	r.Stripped = f.Section(".symtab") == nil && f.Section(".debug_info") == nil

	return r, nil
}

// ─── DWARF function boundary parser ──────────────────────────────────────────

// DWARFFunction is a function boundary from DWARF debug info.
type DWARFFunction struct {
	Name   string `json:"name"`
	LowPC  uint64 `json:"low_pc"`
	HighPC uint64 `json:"high_pc"`
}

// ParseDWARFFunctions extracts function boundaries from DWARF info.
func ParseDWARFFunctions(binaryPath string) ([]DWARFFunction, error) {
	f, err := elf.Open(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("dwarf: elf open: %w", err)
	}
	defer f.Close()

	dw, err := f.DWARF()
	if err != nil {
		return nil, fmt.Errorf("dwarf: no debug info (binary is stripped?): %w", err)
	}

	reader := dw.Reader()
	var funcs []DWARFFunction
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil {
			break
		}
		if entry.Tag != dwarf.TagSubprogram {
			continue
		}
		fn := DWARFFunction{}
		if name, ok := entry.Val(dwarf.AttrName).(string); ok {
			fn.Name = name
		}
		if lo, ok := entry.Val(dwarf.AttrLowpc).(uint64); ok {
			fn.LowPC = lo
		}
		if hi, ok := entry.Val(dwarf.AttrHighpc).(uint64); ok {
			fn.HighPC = hi
		}
		if fn.Name != "" {
			funcs = append(funcs, fn)
		}
	}
	return funcs, nil
}

// ─── nm symbol extraction ─────────────────────────────────────────────────────

// ExtractSymbols runs go tool nm on a binary and returns exported symbol names.
func ExtractSymbols(binaryPath string) ([]string, error) {
	out, err := exec.Command("go", "tool", "nm", binaryPath).Output()
	if err != nil {
		return nil, fmt.Errorf("nm: %w", err)
	}
	var syms []string
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Fields(line)
		if len(parts) >= 3 && (parts[1] == "T" || parts[1] == "t") {
			syms = append(syms, parts[2])
		}
	}
	return syms, nil
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// HardeningScanner implements pipeline.Scanner for binary hardening analysis.
type HardeningScanner struct {
	Binaries []string
}

func (s *HardeningScanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	var findings []pipeline.Finding
	for _, bin := range s.Binaries {
		if _, err := os.Stat(bin); err != nil {
			continue
		}
		result, err := CheckHardening(bin)
		if err != nil {
			logger.Warn("hardening: %s: %v", bin, err)
			continue
		}
		sev := pipeline.SevInfo
		if !result.PIE || result.RELRO == "none" {
			sev = pipeline.SevMedium
		}
		if !result.PIE && result.RELRO == "none" && !result.NXStack {
			sev = pipeline.SevHigh
		}
		findings = append(findings, pipeline.MakeFinding(
			"binary", "binary_hardening", bin, sev,
			fmt.Sprintf("Hardening: PIE=%v RELRO=%s NX=%v stripped=%v",
				result.PIE, result.RELRO, result.NXStack, result.Stripped),
			fmt.Sprintf("Go: %s | Module: %s | Deps: %d", result.GoVersion, result.MainModule, len(result.Deps)),
			pipeline.BinaryFinding{
				Binary:      result.Binary,
				PIE:         result.PIE,
				RELRO:       result.RELRO,
				StackCanary: result.StackCanary,
				NXStack:     result.NXStack,
				GoVersion:   result.GoVersion,
				Stripped:    result.Stripped,
			},
		))
	}
	return findings, nil
}

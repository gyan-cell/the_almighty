// Package sast provides static analysis of Go source code using the stdlib
// go/ast, go/parser, and go/token packages.
package sast

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"the_almighty/internal/logger"
	"the_almighty/internal/pipeline"
)

// ASTFinding is a dangerous pattern found via AST traversal.
type ASTFinding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	RuleID   string `json:"rule_id"`
	Message  string `json:"message"`
	Snippet  string `json:"snippet,omitempty"`
	Severity string `json:"severity"`
}

// ─── Dangerous pattern rules ──────────────────────────────────────────────────

type astRule struct {
	ID       string
	Pkg      string   // package name (e.g. "exec", "os")
	Funcs    []string // function names to flag
	Severity string
	Message  string
	// onlyIfVarArg: only flag if any argument is a variable (not a string literal)
	OnlyIfVarArg bool
}

var astRules = []astRule{
	{
		ID:           "G204",
		Pkg:          "exec",
		Funcs:        []string{"Command", "CommandContext"},
		Severity:     "high",
		Message:      "Subprocess launched with variable arguments — possible command injection",
		OnlyIfVarArg: true,
	},
	{
		ID:       "G101",
		Pkg:      "unsafe",
		Funcs:    []string{"Pointer"},
		Severity: "medium",
		Message:  "Use of unsafe.Pointer",
	},
	{
		ID:           "G304",
		Pkg:          "os",
		Funcs:        []string{"Open", "Create", "OpenFile"},
		Severity:     "medium",
		Message:      "File path derived from variable — possible path traversal",
		OnlyIfVarArg: true,
	},
	{
		ID:           "G307",
		Pkg:          "os",
		Funcs:        []string{"Remove", "RemoveAll", "Rename"},
		Severity:     "low",
		Message:      "Filesystem modification with variable path",
		OnlyIfVarArg: true,
	},
}

// ─── Insecure import rules ─────────────────────────────────────────────────────

var insecureImports = map[string]struct {
	Severity string
	Message  string
}{
	"crypto/md5":  {"high", "MD5 is cryptographically broken — use crypto/sha256 or crypto/sha512"},
	"crypto/sha1": {"medium", "SHA1 is cryptographically weak — use crypto/sha256 or crypto/sha512"},
	"math/rand":   {"medium", "math/rand is not cryptographically secure — use crypto/rand"},
	"crypto/des":  {"high", "DES/3DES is broken — use AES-GCM"},
	"crypto/rc4":  {"high", "RC4 is broken — use AES-GCM"},
}

// ─── SQL injection pattern ────────────────────────────────────────────────────

// detectSQLiInCall returns true if the call looks like db.Query/Exec with fmt.Sprintf argument.
func detectSQLi(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	method := sel.Sel.Name
	if method != "Query" && method != "Exec" && method != "QueryRow" &&
		method != "QueryContext" && method != "ExecContext" {
		return false
	}
	if len(call.Args) == 0 {
		return false
	}
	// First arg is fmt.Sprintf(...)
	inner, ok := call.Args[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	innerSel, ok := inner.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := innerSel.X.(*ast.Ident)
	return ok && pkgIdent.Name == "fmt" && innerSel.Sel.Name == "Sprintf"
}

// hasVarArg returns true if any of the call arguments is a non-literal (variable/expression).
func hasVarArg(args []ast.Expr) bool {
	for _, arg := range args {
		switch arg.(type) {
		case *ast.BasicLit: // string or number literal — not user input
			continue
		default:
			return true
		}
	}
	return false
}

// ─── Core scanner ─────────────────────────────────────────────────────────────

// ScanDir walks a directory and runs all AST rules on every .go file.
func ScanDir(dir string) ([]ASTFinding, error) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool {
		return !fi.IsDir() && strings.HasSuffix(fi.Name(), ".go")
	}, parser.ParseComments)
	if err != nil {
		// Try walking subdirs too
		return scanDirRecursive(dir)
	}

	var findings []ASTFinding
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			findings = append(findings, analyzeFile(fset, file)...)
		}
	}
	return findings, nil
}

func scanDirRecursive(root string) ([]ASTFinding, error) {
	var all []ASTFinding
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable
		}
		if d.IsDir() {
			if d.Name() == "vendor" || d.Name() == ".git" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return nil // skip unparseable files
		}
		all = append(all, analyzeFile(fset, f)...)
		return nil
	})
	return all, err
}

func analyzeFile(fset *token.FileSet, file *ast.File) []ASTFinding {
	var findings []ASTFinding

	// 1. Check insecure imports
	for _, imp := range file.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if info, bad := insecureImports[path]; bad {
			pos := fset.Position(imp.Pos())
			findings = append(findings, ASTFinding{
				File:     pos.Filename,
				Line:     pos.Line,
				Column:   pos.Column,
				RuleID:   "G501",
				Message:  info.Message,
				Snippet:  fmt.Sprintf(`import "%s"`, path),
				Severity: info.Severity,
			})
		}
	}

	// 2. Walk AST for dangerous call expressions
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}

		// SQL injection check
		if detectSQLi(call) {
			pos := fset.Position(call.Pos())
			findings = append(findings, ASTFinding{
				File:     pos.Filename,
				Line:     pos.Line,
				Column:   pos.Column,
				RuleID:   "G202",
				Message:  "Potential SQL injection: fmt.Sprintf used inside DB query call",
				Severity: "high",
			})
		}

		// Dangerous function rules
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgIdent, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}

		for _, rule := range astRules {
			if pkgIdent.Name != rule.Pkg {
				continue
			}
			matched := false
			for _, fn := range rule.Funcs {
				if sel.Sel.Name == fn {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			if rule.OnlyIfVarArg && !hasVarArg(call.Args) {
				continue
			}
			pos := fset.Position(call.Pos())
			findings = append(findings, ASTFinding{
				File:     pos.Filename,
				Line:     pos.Line,
				Column:   pos.Column,
				RuleID:   rule.ID,
				Message:  rule.Message,
				Snippet:  fmt.Sprintf("%s.%s(...)", pkgIdent.Name, sel.Sel.Name),
				Severity: rule.Severity,
			})
		}
		return true
	})

	return findings
}

// ─── Scanner adapter ──────────────────────────────────────────────────────────

// ASTScanner implements pipeline.Scanner.
type ASTScanner struct {
	Dir string
}

func (s *ASTScanner) Run(ctx context.Context) ([]pipeline.Finding, error) {
	findings, err := ScanDir(s.Dir)
	if err != nil {
		return nil, fmt.Errorf("ast_scanner: %w", err)
	}
	logger.Info("ast_scanner: %d findings in %s", len(findings), s.Dir)

	var out []pipeline.Finding
	for _, f := range findings {
		sev := pipeline.Severity(f.Severity)
		if sev == "" {
			sev = pipeline.SevMedium
		}
		out = append(out, pipeline.MakeFinding(
			"sast", "ast", fmt.Sprintf("%s:%d", f.File, f.Line), sev,
			fmt.Sprintf("[%s] %s", f.RuleID, f.Message),
			f.Snippet,
			pipeline.SASTFinding{
				File:     f.File,
				Line:     f.Line,
				Column:   f.Column,
				RuleID:   f.RuleID,
				Message:  f.Message,
				Severity: f.Severity,
				Snippet:  f.Snippet,
			},
		))
	}
	return out, nil
}

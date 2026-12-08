// Package report renders scan results for people and for machines.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"pqc-on-k8s.dev/cli/internal/check"
)

// Meta is context printed with the results.
type Meta struct {
	Source  string   `json:"source"`
	Profile string   `json:"profile"`
	Skipped []string `json:"skipped,omitempty"`
}

// JSON writes the result as indented JSON.
func JSON(w io.Writer, meta Meta, res check.Result, min check.Severity) error {
	res.Findings = filter(res.Findings, min)
	if res.Findings == nil {
		res.Findings = []check.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Meta
		check.Result
	}{meta, res})
}

// Text writes a human readable report.
func Text(w io.Writer, meta Meta, res check.Result, min check.Severity) {
	findings := filter(res.Findings, min)
	fmt.Fprintf(w, "pqc-check: %s, profile %s\n", meta.Source, meta.Profile)
	for _, s := range meta.Skipped {
		fmt.Fprintf(w, "  note: %s\n", s)
	}
	fmt.Fprintln(w)

	for _, f := range findings {
		fmt.Fprintf(w, "%-7s %s  %s %s\n", strings.ToUpper(f.Severity.String()), f.RuleID, f.Kind, resourceName(f))
		fmt.Fprintf(w, "        %s\n", f.Message)
		if f.Remediation != "" {
			fmt.Fprintf(w, "        fix: %s\n", f.Remediation)
		}
		fmt.Fprintln(w)
	}

	var errs, warns, infos int
	for _, f := range res.Findings {
		switch f.Severity {
		case check.SeverityError:
			errs++
		case check.SeverityWarning:
			warns++
		default:
			infos++
		}
	}
	fmt.Fprintf(w, "scanned %d resources (%s)\n", res.Scanned, kindSummary(res.ByKind))
	fmt.Fprintf(w, "%d errors, %d warnings, %d info", errs, warns, infos)
	if hidden := len(res.Findings) - len(findings); hidden > 0 {
		fmt.Fprintf(w, " (%d hidden by --min-severity)", hidden)
	}
	fmt.Fprintln(w)
}

func filter(in []check.Finding, min check.Severity) []check.Finding {
	var out []check.Finding
	for _, f := range in {
		if f.Severity >= min {
			out = append(out, f)
		}
	}
	return out
}

func resourceName(f check.Finding) string {
	if f.Namespace == "" {
		return f.Name
	}
	return f.Namespace + "/" + f.Name
}

func kindSummary(byKind map[string]int) string {
	if len(byKind) == 0 {
		return "none of the supported kinds"
	}
	keys := make([]string, 0, len(byKind))
	for k := range byKind {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", byKind[k], k))
	}
	return strings.Join(parts, ", ")
}

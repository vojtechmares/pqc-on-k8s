// Command pqc-check scans a Kubernetes cluster, or manifest files, for weak
// TLS certificate keys, for cert-manager configuration that produces them,
// and for service mesh and cluster mesh settings that leave traffic without
// mTLS or without the hybrid post-quantum key exchange. It is the no-Kyverno
// counterpart of the policies in policy/.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"pqc-on-k8s.dev/cli/internal/check"
	"pqc-on-k8s.dev/cli/internal/report"
	"pqc-on-k8s.dev/cli/internal/source"
)

// version is set at build time with -ldflags "-X main.version=...". A binary built without it,
// such as one from go install, reports the module version Go recorded in it instead.
var version = "dev"

const usage = `pqc-check - find weak TLS keys and mesh settings without post-quantum protection in Kubernetes

Usage:
  pqc-check [flags]                 scan the cluster in your kubeconfig
  pqc-check -f manifests/ [flags]   scan manifest files offline (no cluster needed)

Profiles:
  baseline  (default) flags RSA keys of 2048 bits or less, including the
            cert-manager default of RSA 2048 when privateKey is unset
  strict    allows only ECDSA with the P-384 curve

Exit codes:
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  usage or runtime error

Flags:
`

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

// buildVersion returns the version set at build time, or else the module version Go recorded:
// v0.1.0 for go install pqc-on-k8s.dev/cli/pqc-check@v0.1.0, a pseudo-version for a commit.
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqc-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	var files multiFlag
	var (
		kubeconfig  = fs.String("kubeconfig", "", "path to the kubeconfig `file` (default: KUBECONFIG or ~/.kube/config)")
		kubeContext = fs.String("context", "", "kubeconfig `context` to use (default: current context)")
		namespace   = fs.String("namespace", "", "only scan this `namespace` (default: all namespaces)")
		profile     = fs.String("profile", "baseline", "key policy: baseline or strict")
		inspect     = fs.Bool("inspect-secrets", false, "read the certificate of Secrets that resources reference, and of the CA and Hubble Secrets of Istio and Cilium (needs get on secrets)")
		output      = fs.String("output", "text", "output format: text or json")
		minSev      = fs.String("min-severity", "warning", "lowest severity to print: info, warning or error")
		failOn      = fs.String("fail-on", "error", "lowest severity that makes the exit code 1: info, warning, error or none")
		showVersion = fs.Bool("version", false, "print the version and exit")
	)
	fs.Var(&files, "f", "manifest `path` to scan offline: a file, a directory or - for stdin (repeatable)")
	fs.StringVar(namespace, "n", "", "shorthand for --namespace")
	fs.StringVar(output, "o", "text", "shorthand for --output")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "pqc-check", buildVersion())
		return 0
	}

	fail := func(format string, a ...interface{}) int {
		fmt.Fprintf(stderr, "pqc-check: "+format+"\n", a...)
		return 2
	}

	prof := check.Profile(*profile)
	if prof != check.ProfileBaseline && prof != check.ProfileStrict {
		return fail("unknown profile %q (use baseline or strict)", *profile)
	}
	if *output != "text" && *output != "json" {
		return fail("unknown output format %q (use text or json)", *output)
	}
	min, err := check.ParseSeverity(*minSev)
	if err != nil {
		return fail("%v", err)
	}
	failSev, failEnabled := check.SeverityError, true
	if strings.EqualFold(*failOn, "none") {
		failEnabled = false
	} else if failSev, err = check.ParseSeverity(*failOn); err != nil {
		return fail("%v", err)
	}

	opts := check.Options{Profile: prof}
	meta := report.Meta{Profile: string(prof)}

	if len(files) > 0 {
		f, err := source.LoadFiles(files, stdin)
		if err != nil {
			return fail("%v", err)
		}
		meta.Source = fmt.Sprintf("%d manifest objects from %d path(s)", len(f.Objects), len(files))
		// Secrets given as manifests are always usable; they were supplied on purpose.
		if f.HasSecrets() {
			opts.Secrets = f
		}
		res := check.New(opts).Run(f.Objects)
		return finish(stdout, stderr, *output, meta, res, min, failSev, failEnabled)
	}

	cluster, err := source.NewCluster(*kubeconfig, *kubeContext)
	if err != nil {
		return fail("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	listed, notes, err := cluster.List(ctx, *namespace, check.Registry())
	if err != nil {
		return fail("%v", err)
	}
	for _, n := range notes {
		meta.Skipped = append(meta.Skipped, fmt.Sprintf("could not list %s: %s", n.Kind, n.Reason))
	}
	scope := "all namespaces"
	if *namespace != "" {
		scope = "namespace " + *namespace
	}
	meta.Source = fmt.Sprintf("cluster %s (%s)", cluster.Host, scope)
	if *inspect {
		opts.Secrets = cluster
	}
	res := check.New(opts).Run(listed)
	return finish(stdout, stderr, *output, meta, res, min, failSev, failEnabled)
}

func finish(stdout, stderr io.Writer, format string, meta report.Meta, res check.Result, min, failSev check.Severity, failEnabled bool) int {
	if format == "json" {
		if err := report.JSON(stdout, meta, res, min); err != nil {
			fmt.Fprintf(stderr, "pqc-check: %v\n", err)
			return 2
		}
	} else {
		report.Text(stdout, meta, res, min)
	}
	if !failEnabled {
		return 0
	}
	if max, any := res.MaxSeverity(); any && max >= failSev {
		return 1
	}
	return 0
}

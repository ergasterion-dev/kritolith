// Command kritolith verifies security reports before maintainers read them.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/ergasterion-dev/kritolith/internal/report"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// resolveVersion prefers the linked-in version. Without one, as after
// "go install module@tag", it uses the module version Go recorded in the
// binary.
func resolveVersion(linked string, info *debug.BuildInfo) string {
	if linked != "dev" || info == nil {
		return linked
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	return linked
}

const usage = `Usage: kritolith <command> [flags]

Commands:
  check     verify a single report: a file, or a GitHub advisory with --ghsa
  ingest    verify a report from a raw email message (--eml)
  serve     receive GitHub webhooks and verify each new private report
  keygen    create the ed25519 key that signs verdicts
  verify-bundle
            check a signed evidence bundle
  eval      run the eval corpus and print the scoreboard
  osv       manage the local OSV mirror (run "kritolith osv sync -h")
  version   print the version

Run "kritolith <command> -h" for command flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runIO(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run executes one CLI invocation and returns the process exit code:
// 0 success, 1 runtime failure, 2 usage error.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runIO(ctx, args, strings.NewReader(""), stdout, stderr)
}

// runIO is run with standard input, for the commands that read a
// report from it.
func runIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "check":
		return runCheck(ctx, args[1:], stdout, stderr)
	case "ingest":
		return runIngest(ctx, args[1:], stdin, stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	case "keygen":
		return runKeygen(ctx, args[1:], stdout, stderr)
	case "verify-bundle":
		return runVerifyBundle(args[1:], stdout, stderr)
	case "eval":
		return runEval(ctx, args[1:], stdout, stderr)
	case "osv":
		return runOSV(ctx, args[1:], stdout, stderr)
	case "version":
		info, _ := debug.ReadBuildInfo() // info is nil when not available
		fmt.Fprintf(stdout, "kritolith %s\n", resolveVersion(version, info))
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "kritolith: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

// fail prints a runtime error and returns the exit code for it. err may
// carry reporter-controlled text (a hostile title, PoC name, ...), so it
// is passed through report.Printable before reaching the terminal.
func fail(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "kritolith: %s\n", report.Printable(err.Error()))
	return 1
}

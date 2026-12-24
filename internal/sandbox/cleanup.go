package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"unicode"

	"github.com/ergasterion-dev/kritolith/internal/config"
)

// removeScratch removes one scratch tree; tests replace it.
var removeScratch = removeAllForce

// fastRemoveAll is removeAllForce's first attempt; tests make it fail
// to force the fallback.
var fastRemoveAll = os.RemoveAll

// beforeForceChmod runs just before the fallback gives a directory
// u+rwx, with the directory's path; tests use it to swap the directory
// for a symlink at that moment.
var beforeForceChmod = func(string) {}

// removeAllForce removes root even when the tree holds directories
// without owner write or search permission (`go mod download` makes
// module directories 0555; a PoC can chmod what it writes). A plain
// RemoveAll comes first; if it fails, forceRemoveTree walks the tree,
// gives every real directory u+rwx and removes it. A symlink, including
// root itself, is removed as a link: nothing is ever chmodded or removed
// through one, even when a still-running writer swaps a directory for a
// link while the walk is under way (on Linux every step is relative to
// a directory fd opened with O_NOFOLLOW, and the chmod goes through
// that fd).
func removeAllForce(root string) error {
	fi, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return os.Remove(root)
	}
	if err := fastRemoveAll(root); err == nil {
		return nil
	}
	return forceRemoveTree(root)
}

// errnoText is the system error of a filesystem failure without its
// path, for logs that must not carry repository or report text.
func errnoText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err.Error()
	}
	return "unknown error"
}

// checkProxy is the Runner's own check of the GOPROXY value, on top of
// config validation: one URL, never a list that could fall back to
// "direct", never the keywords direct or off, never file://.
func checkProxy(p string) error {
	switch {
	case p == "", strings.ContainsAny(p, ",|"), strings.IndexFunc(p, unicode.IsSpace) >= 0,
		p == "direct", p == "off", strings.HasPrefix(strings.ToLower(p), "file:"):
		return fmt.Errorf("goproxy must be a single proxy URL")
	}
	return config.ValidateGoProxy(p)
}

// resultLineRe matches a test result line of `-test.v` output.
var resultLineRe = regexp.MustCompile(`^--- (PASS|SKIP|FAIL): (\S+) \(`)

// requestedTests names what a test or fuzz PoC asks to run: its test
// functions, or the fuzz target. A program PoC names nothing.
func (p PoC) requestedTests() []string {
	switch p.Shape {
	case ShapeTest:
		return p.TestNames
	case ShapeFuzz:
		return []string{p.FuzzName}
	}
	return nil
}

// passedAllRequested decides whether a test or fuzz run that exited 0
// really passed: every requested test (or the fuzz target) has its own
// top-level "--- PASS: <name>" line, the run shows that it finished, and
// nothing requested, nor any of its subtests or seeds, was skipped. It
// finished when a line ending in the testing package's "PASS" follows
// those results (other output may be glued before it), or when it left a
// coverage profile (a PoC may redirect os.Stdout, which loses "PASS"; the
// testing package writes the profile after the tests, os.Exit does not).
// It returns "" when it passed, ReasonSkipped when something was skipped,
// ReasonNoTestsRan when a test has no PASS line, ReasonUnfinished when
// only the proof of finishing is missing. A t.Skip ends with exit 0 and
// "PASS", and os.Exit(0) ends with exit 0 and neither proof: neither says
// anything about the code. The PoC controls its output and the profile,
// so they can only withhold a pass, never prove one. Program PoCs always
// pass here.
func passedAllRequested(p PoC, out, coverage []byte) string {
	if p.Shape != ShapeTest && p.Shape != ShapeFuzz {
		return ""
	}
	names := p.requestedTests()
	passed := map[string]int{}
	// Line indexes of each first "--- PASS:" and of the last line ending
	// in "PASS".
	final := -1
	for i, l := range splitLines(out) {
		// Before the length cap: glued output can make this line long.
		if strings.HasSuffix(l, "PASS") {
			final = i
		}
		if len(l) > maxLineBytes {
			continue
		}
		trimmed := strings.TrimLeft(l, " \t")
		m := resultLineRe.FindStringSubmatch(trimmed)
		if m == nil {
			continue
		}
		switch m[1] {
		case "SKIP":
			for _, n := range names {
				if m[2] == n || strings.HasPrefix(m[2], n+"/") {
					return ReasonSkipped
				}
			}
		case "PASS":
			if _, seen := passed[m[2]]; !seen && trimmed == l {
				passed[m[2]] = i
			}
		}
	}
	last := -1
	for _, n := range names {
		i, ok := passed[n]
		if !ok {
			return ReasonNoTestsRan
		}
		last = max(last, i)
	}
	if final <= last && len(coverage) == 0 {
		return ReasonUnfinished
	}
	return ""
}

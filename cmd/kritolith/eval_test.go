package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ergasterion-dev/kritolith/internal/config"
	"github.com/ergasterion-dev/kritolith/internal/sandbox"
)

// TestEvalOnRepoCorpus runs the whole corpus, which clones about
// twenty real repositories from GitHub and takes several minutes. It
// runs only when KRITOLITH_CORPUS_TEST=1, which `make test` and
// `make ci` set, so a plain `go test ./...` stays quick for someone
// who has just cloned the repository.
func TestEvalOnRepoCorpus(t *testing.T) {
	if os.Getenv("KRITOLITH_CORPUS_TEST") != "1" {
		t.Skip("set KRITOLITH_CORPUS_TEST=1 (or use `make test`) to run the full corpus; it clones about twenty repositories")
	}
	useRealGitHub(t)
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"eval", "--corpus", "../../testdata/corpus", "--data-dir", filepath.Join(t.TempDir(), "data")}, &out, &errOut)
	if code != 0 {
		t.Fatalf("code = %d\nstdout: %s\nstderr: %s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"fab-001-invented-method", "INCONCLUSIVE", "must be 0"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out.String())
		}
	}
}

func TestEvalBadCorpus(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"eval", "--corpus", t.TempDir() + "/nope"}, &out, &errOut); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
}

func TestEvalWithConfig(t *testing.T) {
	// This test's job is only to prove that --config is accepted and wired
	// into the pipeline (an empty {} config means no LLM providers, so
	// extraction stays deterministic-only). It does not need the full
	// testdata/corpus for that: TestEvalOnRepoCorpus already exercises the
	// full corpus, including real GitHub clones. Grounding now runs
	// unconditionally (see check.go/eval.go), so pointing this test at the
	// full corpus would turn a fast unit test into a slow, network-heavy
	// one. Use a tiny corpus subset made of two fabricated cases that
	// target placeholder repos (example/widgets, example/pipeline): the
	// clone attempt fails fast and grounding degrades gracefully, so the
	// eval pipeline still runs end to end without any real network clone.
	corpus := t.TempDir()
	for _, id := range []string{"fab-018-needs-info", "fab-019-needs-info"} {
		src := filepath.Join("..", "..", "testdata", "corpus", "fabricated", id)
		dst := filepath.Join(corpus, "fabricated", id)
		if err := os.MkdirAll(dst, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
			t.Fatal(err)
		}
	}

	cfgPath := filepath.Join(t.TempDir(), "kritolith.json")
	if err := os.WriteFile(cfgPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"eval", "--corpus", corpus, "--config", cfgPath}, &out, &errOut)
	if code != 0 {
		t.Fatalf("code = %d\nstdout: %s\nstderr: %s", code, out.String(), errOut.String())
	}
}

func TestEvalBadConfig(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"eval", "--corpus", "../../testdata/corpus", "--config", filepath.Join(t.TempDir(), "missing.json")}, &out, &errOut)
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
}

// --case runs a chosen part of the corpus. fab-018 names a placeholder
// repository, so nothing is cloned.
func TestEvalCase(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"eval", "--corpus", "../../testdata/corpus", "--case", "fab-018-needs-info"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("code = %d\nstdout: %s\nstderr: %s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "fab-018-needs-info") || strings.Contains(out.String(), "fab-019-needs-info") {
		t.Errorf("want only the selected case:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "cases:") {
		t.Errorf("want the summary for the selection:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"eval", "--corpus", "../../testdata/corpus", "--case", "no-such-case"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), `no corpus case "no-such-case"`) {
		t.Fatalf("code = %d, stderr = %q", code, errOut.String())
	}
}

// smallCorpus copies two placeholder-repo cases (nothing is cloned).
func smallCorpus(t *testing.T) string {
	t.Helper()
	corpus := t.TempDir()
	for _, id := range []string{"fab-018-needs-info", "fab-019-needs-info"} {
		src := filepath.Join("..", "..", "testdata", "corpus", "fabricated", id)
		dst := filepath.Join(corpus, "fabricated", id)
		if err := os.MkdirAll(dst, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
			t.Fatal(err)
		}
	}
	return corpus
}

// eval with --config builds the sandbox exactly as check does.
func TestEvalWithSandboxConfig(t *testing.T) {
	corpus := smallCorpus(t)
	cfgPath := writeConfigFile(t, `{"sandbox":{"rootfs":"/srv/kritolith/rootfs"}}`)

	t.Run("available", func(t *testing.T) {
		fake := &fakeSandbox{}
		built := 0
		stubSandbox(t, func(string, string) error { return nil },
			func(cfg config.Sandbox, _ sandbox.SourceResolver, workDir, dataDir string) (sandboxRunner, error) {
				built++
				if !strings.HasSuffix(workDir, "-sandbox") || workDir != dataDir+"-sandbox" {
					t.Errorf("workDir %q, dataDir %q", workDir, dataDir)
				}
				return fake, nil
			})
		var out, errOut bytes.Buffer
		if code := run(context.Background(), []string{"eval", "--corpus", corpus, "--config", cfgPath}, &out, &errOut); code != 0 {
			t.Fatalf("code = %d\nstdout: %s\nstderr: %s", code, out.String(), errOut.String())
		}
		if built != 1 || fake.closes != 1 {
			t.Fatalf("built %d, closed %d; want 1, 1", built, fake.closes)
		}
		if !strings.Contains(out.String(), "Real reports with a runnable PoC reproduced: 0 of 0 (target >= 60%)\n") {
			t.Fatalf("scoreboard:\n%s", out.String())
		}
	})
	t.Run("unavailable", func(t *testing.T) {
		stubSandbox(t, func(string, string) error { return nil },
			func(config.Sandbox, sandbox.SourceResolver, string, string) (sandboxRunner, error) {
				return nil, &sandbox.Unavailable{Reason: "gVisor needs a Linux host"}
			})
		var out, errOut bytes.Buffer
		if code := run(context.Background(), []string{"eval", "--corpus", corpus, "--config", cfgPath}, &out, &errOut); code != 0 {
			t.Fatalf("code = %d\nstderr: %s", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "kritolith: sandbox unavailable: gVisor needs a Linux host; PoCs will not be run\n") ||
			!strings.Contains(out.String(), "; sandbox not configured") {
			t.Fatalf("stdout:\n%s\nstderr:\n%s", out.String(), errOut.String())
		}
	})
}

// Without --config, eval never touches the sandbox.
func TestEvalWithoutConfigNoSandbox(t *testing.T) {
	stubSandbox(t,
		func(string, string) error { t.Error("sweep ran"); return nil },
		func(config.Sandbox, sandbox.SourceResolver, string, string) (sandboxRunner, error) {
			t.Error("sandbox built")
			return nil, nil
		})
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"eval", "--corpus", smallCorpus(t)}, &out, &errOut); code != 0 {
		t.Fatalf("code = %d\nstderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "sandbox not configured") {
		t.Fatalf("scoreboard:\n%s", out.String())
	}
}

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fixtureSHA is the head commit of the local repositories that stand in
// for GitHub in this package's tests.
var fixtureSHA string

// fixtureRepos are the repositories the tests can clone. Any other
// name fails to clone at once, without leaving the machine.
var fixtureRepos = []string{"a/b", "golang/net"}

// gitRedirectEnv is what TestMain sets to keep git off the network.
var gitRedirectEnv = []string{"GIT_CONFIG_GLOBAL", "GIT_ALLOW_PROTOCOL"}

// originalGitEnv holds the values TestMain replaced, for the one test
// that needs the real GitHub (see useRealGitHub).
var originalGitEnv = map[string]string{}

func TestMain(m *testing.M) { os.Exit(runTests(m)) }

// runTests points every clone of https://github.com/ at a local fixture
// and allows git no protocol but file, then runs the tests.
func runTests(m *testing.M) int {
	// Set when the tests run inside a git hook; the fixtures must not
	// be built in the hook's repository.
	for _, name := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR"} {
		os.Unsetenv(name)
	}
	for _, name := range gitRedirectEnv {
		if v, ok := os.LookupEnv(name); ok {
			originalGitEnv[name] = v
		}
	}
	root, err := os.MkdirTemp("", "kritolith-fixtures-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "fixtures:", err)
		return 1
	}
	defer os.RemoveAll(root)
	if err := redirectGitHub(root); err != nil {
		fmt.Fprintln(os.Stderr, "fixtures:", err)
		return 1
	}
	return m.Run()
}

func redirectGitHub(root string) error {
	gitconfig := filepath.Join(root, "gitconfig")
	repos := filepath.Join(root, "repos")
	cfg := fmt.Sprintf("[url %q]\n\tinsteadOf = https://github.com/\n", filepath.ToSlash(repos)+"/")
	if err := os.WriteFile(gitconfig, []byte(cfg), 0o600); err != nil {
		return err
	}
	os.Setenv("GIT_CONFIG_GLOBAL", gitconfig)
	os.Setenv("GIT_ALLOW_PROTOCOL", "file")

	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		return err
	}
	for name, content := range map[string]string{
		"go.mod":    "module example.org/parser\n\ngo 1.22\n",
		"parser.go": "package parser\n\nfunc readAll() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	git := func(args ...string) (string, error) {
		cmd := exec.Command("git", args...)
		cmd.Dir = src
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("git %v: %w: %s", args, err, out)
		}
		return strings.TrimSpace(string(out)), nil
	}
	steps := [][]string{
		{"init", "-q", "-b", "main"},
		{"add", "."},
		{"-c", "user.name=test", "-c", "user.email=test@test.example", "commit", "-q", "-m", "init"},
	}
	for _, repo := range fixtureRepos {
		steps = append(steps, []string{"clone", "-q", "--bare", src, filepath.Join(repos, repo+".git")})
	}
	for _, args := range steps {
		if _, err := git(args...); err != nil {
			return err
		}
	}
	var err error
	fixtureSHA, err = git("rev-parse", "HEAD")
	return err
}

// useRealGitHub undoes TestMain's redirect for one test.
func useRealGitHub(t *testing.T) {
	t.Helper()
	for _, name := range gitRedirectEnv {
		v, ok := originalGitEnv[name]
		t.Setenv(name, v) // restores the redirect when the test ends
		if !ok {
			os.Unsetenv(name)
		}
	}
}

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRootfsWarnings(t *testing.T) {
	const (
		denied     = "mount deny list"
		noCompiler = "no C compiler"
	)
	compiler := func(name string) func(t *testing.T, rootfs string) {
		return func(t *testing.T, rootfs string) {
			dir := filepath.Join(rootfs, "usr", "bin")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	tests := []struct {
		name  string
		setup func(t *testing.T, rootfs string)
		// forbidden returns the forbidden paths for a rootfs.
		forbidden func(rootfs string) []string
		want      []string // one substring per warning, in order
	}{
		{"gcc", compiler("gcc"), nil, nil},
		{"cc", compiler("cc"), nil, nil},
		{"clang", compiler("clang"), nil, nil},
		{"no compiler", func(*testing.T, string) {}, nil, []string{noCompiler}},
		{"forbidden", compiler("gcc"), func(r string) []string { return []string{filepath.Dir(r)} }, []string{denied}},
		{"forbidden and no compiler", func(*testing.T, string) {}, func(r string) []string { return []string{r} }, []string{denied, noCompiler}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rootfs := realTempDir(t)
			tt.setup(t, rootfs)
			var forbidden []string
			if tt.forbidden != nil {
				forbidden = tt.forbidden(rootfs)
			}
			got := RootfsWarnings(rootfs, forbidden...)
			if len(got) != len(tt.want) {
				t.Fatalf("warnings = %q, want %d", got, len(tt.want))
			}
			for i, w := range tt.want {
				if !strings.Contains(got[i], w) {
					t.Errorf("warning %q does not mention %q", got[i], w)
				}
			}
		})
	}
}

func TestRootfsWarningsDenyList(t *testing.T) {
	got := RootfsWarnings("/etc")
	if len(got) == 0 || !strings.Contains(got[0], "mount deny list") || !strings.Contains(got[0], "overlaps forbidden path") {
		t.Fatalf("warnings = %q, want the deny list reason", got)
	}
}

// A rootfs that cannot be read is Available's business, not a warning.
func TestRootfsWarningsUnreadableRootfs(t *testing.T) {
	for _, rootfs := range []string{"", filepath.Join(t.TempDir(), "missing")} {
		if got := RootfsWarnings(rootfs); got != nil {
			t.Errorf("RootfsWarnings(%q) = %q, want none", rootfs, got)
		}
	}
}

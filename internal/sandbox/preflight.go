package sandbox

// RootfsWarnings says what will limit every run with this rootfs, for
// the operator to read once at startup. forbidden are the paths the
// Runner was given with WithForbidden. It changes nothing: a run still
// reports its own outcome. A rootfs that is unset or cannot be listed
// gives no warnings; Available reports that.
func RootfsWarnings(rootfs string, forbidden ...string) []string {
	if _, err := DirTree(rootfs).ReadDir("."); rootfs == "" || err != nil {
		return nil
	}
	var out []string
	if err := checkRootfs(rootfs, forbidden); err != nil {
		out = append(out, "sandbox.rootfs is refused by the mount deny list, so every PoC run will end INCONCLUSIVE: "+err.Error())
	}
	if !hasCCompiler(rootfs) {
		out = append(out, "sandbox.rootfs has no C compiler (gcc, cc or clang), which test PoCs need for the race detector: PoCs are built without -race, so a data race goes unseen and a clean run ends INCONCLUSIVE")
	}
	return out
}

// checkRootfs applies to the rootfs the check every container start
// applies to it: symlinks resolved, then the built-in and forbidden
// deny lists.
func checkRootfs(rootfs string, forbidden []string) error {
	spec, err := resolveSpec(ContainerSpec{Rootfs: rootfs, Forbidden: forbidden})
	if err != nil {
		return err
	}
	return checkSource(spec.Rootfs, spec.Forbidden)
}

// hasCCompiler reports whether the rootfs has a C compiler, which -race
// needs (through cgo). It only reads the rootfs directory listing;
// links that leave the rootfs are not followed.
func hasCCompiler(rootfs string) bool {
	t := DirTree(rootfs)
	for _, d := range []string{"usr/bin", "usr/local/bin", "bin"} {
		names, err := t.ReadDir(d)
		if err != nil {
			continue
		}
		for _, n := range names {
			if n == "gcc" || n == "cc" || n == "clang" {
				return true
			}
		}
	}
	return false
}

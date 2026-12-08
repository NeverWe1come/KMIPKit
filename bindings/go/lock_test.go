package kmipkit_test

import (
	"os"
	"strings"
	"testing"
)

// lockedVersions reads the name and version of every package of a
// Cargo.lock. The file is TOML written by Cargo, always in the same shape,
// so the lines are enough.
func lockedVersions(t *testing.T, path string) map[string]string {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	versions := map[string]string{}
	name := ""
	for _, line := range strings.Split(string(text), "\n") {
		if value, ok := strings.CutPrefix(line, "name = "); ok {
			name = strings.Trim(value, `"`)
		} else if value, ok := strings.CutPrefix(line, "version = "); ok && name != "" {
			// A crate locked at two versions keeps them both.
			versions[name] += strings.Trim(value, `"`) + " "
			name = ""
		}
	}
	return versions
}

// The test server (testserver/) is a project of its own, outside the
// workspace like fuzz/, so it has its own Cargo.lock. It must not drift from
// the workspace's: every crate both use is locked at the same version, so
// the servers the Go tests talk to are built from what the Rust tests use.
func TestTestServerLockMatchesWorkspace(t *testing.T) {
	workspace := lockedVersions(t, "../../Cargo.lock")
	server := lockedVersions(t, "testserver/Cargo.lock")
	for name, version := range server {
		if name == "kmipkit-go-testserver" {
			continue
		}
		if workspace[name] != version {
			t.Errorf("testserver/Cargo.lock has %s %s; the workspace has %q: "+
				"copy the root Cargo.lock to testserver/ and run `cargo build --manifest-path testserver/Cargo.toml`",
				name, version, workspace[name])
		}
	}
}

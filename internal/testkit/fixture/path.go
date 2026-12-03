package fixture

import (
	"os"
	"path/filepath"
	"testing"
)

// Record the package directory before a test changes the process working directory.
var packageDir, packageDirErr = os.Getwd()

// RepoPath resolves a checked-in fixture from any test package in the module.
func RepoPath(tb testing.TB, path string) string {
	tb.Helper()
	if packageDirErr != nil {
		tb.Fatal(packageDirErr)
	}
	for dir := packageDir; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, path)
		}
		if dir == filepath.Dir(dir) {
			tb.Fatalf("no go.mod above %s", packageDir)
		}
	}
}

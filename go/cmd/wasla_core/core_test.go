package main

// Regression test for the URL Test failure Jana reported 2026-12-11:
// every URL Test failed on every profile with
// "[<profile>] test error: initialize cache-file: timeout" while a profile
// was running.
//
// Cause: every box created with a PlatformLogWriter gets a cache-file
// service whose default path is "./cache.db" in the process CWD, and bbolt
// opens it with an exclusive lock (1s timeout, 10 retries). The running
// main box holds the lock, so a test box sharing the path could never
// start. createTestBox gives each test box its own temp cache file, so the
// main box, a test box, and concurrent test boxes must all start side by
// side — and no temp cache file may be left behind.

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

const testBoxConfig = `{
  "log": {"level": "info"},
  "outbounds": [{"type": "direct", "tag": "direct"}]
}`

func countTestCacheFiles(t *testing.T) int {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(os.TempDir(), "wasla-test-cache-*.db"))
	if err != nil {
		t.Fatalf("glob temp dir: %v", err)
	}
	return len(matches)
}

func TestCreateTestBoxNoCacheFileContention(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	// The running main box owns ./cache.db.
	mainBox, mainCancel, _, _, err := createBox([]byte(testBoxConfig), nil)
	if err != nil {
		t.Fatalf("main box failed to start: %v", err)
	}
	defer mainCancel()
	defer mainBox.Close()
	if _, err := os.Stat(filepath.Join(dir, "cache.db")); err != nil {
		t.Fatalf("expected cache.db in CWD: %v", err)
	}
	before := countTestCacheFiles(t)

	// A test box must start alongside the running main box.
	testBox, testCancel, cleanup, err := createTestBox([]byte(testBoxConfig))
	if err != nil {
		t.Fatalf("test box failed to start alongside the main box: %v", err)
	}
	testCancel()
	if err := testBox.Close(); err != nil {
		t.Fatalf("test box close: %v", err)
	}
	cleanup()
	if n := countTestCacheFiles(t); n != before {
		t.Fatalf("test cache file left behind: %d before, %d after", before, n)
	}

	// Concurrent test boxes (the batch URL Test path) must not contend
	// with each other either.
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, cancel, cl, err := createTestBox([]byte(testBoxConfig))
			if err != nil {
				errs <- err
				return
			}
			cancel()
			_ = b.Close()
			cl()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent test box failed: %v", err)
	}
	if n := countTestCacheFiles(t); n != before {
		t.Fatalf("test cache files left behind after batch: %d before, %d after", before, n)
	}
}

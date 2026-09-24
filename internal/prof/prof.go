package prof

import (
	"fmt"
	"os"
	"runtime/pprof"
)

// Start begins a CPU profile in the file at path and returns the function that
// finishes it. The returned function must be called exactly once: a profile
// that is never stopped is a file with a header and no samples.
func Start(path string) (stop func(), err error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("create CPU profile %s: %w", path, err)
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("start CPU profile: %w", err)
	}
	return func() {
		// In this order: the profile is written out by Stop, and closing the
		// file first would truncate it to whatever had already been flushed.
		pprof.StopCPUProfile()
		if err := f.Close(); err != nil {
			// A PGO build reads this file. Truncated, it is a slower binary
			// with nothing to say why, so the failure is printed even though
			// the relay is on its way out and cannot act on it.
			fmt.Fprintf(os.Stderr, "prof: close %s: %v\n", path, err)
		}
	}, nil
}

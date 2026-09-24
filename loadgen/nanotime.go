package loadgen

import (
	_ "unsafe" // for go:linkname
)

// nanotime returns the runtime's monotonic int64 clock without the wall-clock
// data returned by time.Now. The pacer reads it once per batch.
//
//go:linkname nanotime runtime.nanotime
func nanotime() int64

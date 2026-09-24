package pin

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
)

// ToCPU pins the calling OS thread to cpu.
// The caller must hold runtime.LockOSThread
// so the goroutine cannot leave the pinned thread.
func ToCPU(cpu int) error {
	var set unix.CPUSet
	set.Zero()
	set.Set(cpu)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		return fmt.Errorf("pin thread to CPU %d: %w", cpu, err)
	}
	return nil
}

// LockAndPin locks the goroutine to its thread and pins that thread to cpu.
// A negative cpu locks without pinning. The returned function releases the lock.
func LockAndPin(cpu int) (func(), error) {
	runtime.LockOSThread()
	if cpu < 0 {
		return runtime.UnlockOSThread, nil
	}
	if err := ToCPU(cpu); err != nil {
		runtime.UnlockOSThread()
		return func() {}, err
	}
	return runtime.UnlockOSThread, nil
}

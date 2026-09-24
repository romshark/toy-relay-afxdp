// Package deploy builds relay binaries and applies registry-defined machine
// settings for a measurement.
//
// Settings include CPU affinity, IRQ affinity, governors, ring sizes,
// and rig isolation. Cleanup restores the previous state.
package deploy

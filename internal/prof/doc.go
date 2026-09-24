// Package prof records CPU profiles for profile-guided optimization.
//
// A relay started with -cpuprofile writes its profile on exit.
// Go builds use a profile named default.pgo in the command directory.
// scripts/pgo.sh merges profiles from small and MTU-sized traffic.
package prof

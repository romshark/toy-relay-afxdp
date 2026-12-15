package impls

import (
	"strconv"
	"strings"
	"testing"
)

// TestOnlyGoDeploymentsCarryGoRuntimeSettings tests that runtime settings are
// present on tuned Go deployments and absent elsewhere.
func TestOnlyGoDeploymentsCarryGoRuntimeSettings(t *testing.T) {
	for _, im := range All {
		isGo := strings.HasPrefix(im.Pkg, "./cmd/")
		env := ""
		if im.Tuning != nil {
			env = strings.Join(im.Tuning.Env, " ")
		}
		switch {
		case !isGo && env != "":
			t.Errorf("%s builds %s, which is not Go, but is started with %q",
				im.Name, im.Pkg, env)
		case isGo && im.Tuning != nil && env == "":
			t.Errorf("%s is a tuned Go deployment with no runtime settings; "+
				"every other one has them, so this is probably afxdpTuned "+
				"where afxdpTunedGo was meant", im.Name)
		}
	}
}

// TestEveryAfxdpRowPinsItsXDPMode tests that measured rows select copy or
// zero-copy explicitly instead of using the auto fallback.
func TestEveryAfxdpRowPinsItsXDPMode(t *testing.T) {
	for _, im := range All {
		switch im.Pkg {
		case pkgGo, pkgGoOpt, pkgC, pkgRust, pkgZig:
		default:
			continue
		}
		mode := ""
		args := im.Args(Params{})
		for i, a := range args {
			if a == "-xdp-mode" && i+1 < len(args) {
				mode = args[i+1]
			}
		}
		switch mode {
		case "zerocopy", "copy":
		case "":
			t.Errorf("%s passes no -xdp-mode, so it takes the binary's auto default "+
				"and may measure copy mode under a zero-copy name", im.Name)
		default:
			t.Errorf("%s passes -xdp-mode %s; a measured row insists on zerocopy "+
				"or asks for copy", im.Name, mode)
		}
	}
}

// TestNamesAreUnique tests that table and command selectors cannot shadow a
// deployment.
func TestNamesAreUnique(t *testing.T) {
	seen := make(map[string]string, len(All))
	for _, im := range All {
		if pkg, dup := seen[im.Name]; dup {
			t.Errorf("two deployments named %s: %s and %s", im.Name, pkg, im.Pkg)
		}
		seen[im.Name] = im.Pkg
	}
}

// TestRelayCPUFlagMatchesTuning tests that -cpu matches the CPU affinity in
// the deployment tuning.
func TestRelayCPUFlagMatchesTuning(t *testing.T) {
	for _, im := range All {
		if im.Tuning == nil {
			continue
		}
		args := im.Args(Params{})
		cpu, ok := flagValue(args, "-cpu")
		if !ok {
			continue
		}
		if want := strconv.Itoa(im.Tuning.RelayCPU); cpu != want {
			t.Errorf("%s passes -cpu %s but its tuning pins it to %s",
				im.Name, cpu, want)
		}
	}
}

// flagValue returns the value following name in a command line.
func flagValue(args []string, name string) (string, bool) {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

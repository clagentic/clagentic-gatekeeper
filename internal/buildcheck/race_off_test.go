//go:build !race

package buildcheck

// raceEnabled reports whether the test binary was built with the race detector.
const raceEnabled = false

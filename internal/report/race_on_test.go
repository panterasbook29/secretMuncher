//go:build race

package report

// raceDetector: the race detector slows code down 5 to 20 times, so
// wall-clock checks scale their limits.
const raceDetector = true

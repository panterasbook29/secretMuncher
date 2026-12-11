//go:build race

package manifest

// raceEnabled loosens the cost bounds of TestLinearTimeOnHostileInput. The
// race detector slows code down several times and makes sync.Pool drop
// items, so regexp allocates far more than in a normal build.
const raceEnabled = true

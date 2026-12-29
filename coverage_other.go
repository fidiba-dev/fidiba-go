//go:build !unix

package fidiba

const oNoFollow = 0

// blindCheck cannot see child processes here (coverage runs on Linux).
type blindCheck struct{ live func() bool }

func newBlindCheck() blindCheck { return blindCheck{live: func() bool { return false }} }

func (b *blindCheck) check() (live, reaped bool) { return b.live(), false }

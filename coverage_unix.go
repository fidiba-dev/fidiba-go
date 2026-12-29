//go:build unix

package fidiba

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

const oNoFollow = syscall.O_NOFOLLOW

// blindCheck sees child processes: those alive now (Linux: /proc), and those reaped since the last check (the
// children's resource usage, which grows whenever one is waited for). Children reaped before coverage started are
// not counted.
type blindCheck struct {
	last syscall.Rusage
	live func() bool
}

func newBlindCheck() blindCheck {
	b := blindCheck{live: liveChildren}
	_ = syscall.Getrusage(syscall.RUSAGE_CHILDREN, &b.last)
	return b
}

func (b *blindCheck) check() (live, reaped bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_CHILDREN, &ru); err != nil || ru != b.last {
		reaped = true
	}
	b.last = ru
	return b.live(), reaped
}

// liveChildren reports a child process of this one (zombies included) on Linux; elsewhere only reaped children are
// seen.
func liveChildren() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	tasks, err := filepath.Glob("/proc/self/task/*/children")
	if err == nil && len(tasks) > 0 {
		for _, t := range tasks {
			b, err := os.ReadFile(t)
			if err != nil || strings.TrimSpace(string(b)) != "" {
				return true // unreadable: assume one
			}
		}
		return false
	}
	// No children files (a kernel without CONFIG_PROC_CHILDREN): any process whose parent is this one.
	stats, _ := filepath.Glob("/proc/[0-9]*/stat")
	me := strconv.Itoa(os.Getpid())
	for _, st := range stats {
		b, err := os.ReadFile(st)
		if err != nil {
			continue // gone
		}
		// pid (comm) state ppid ...: comm may hold spaces and parentheses, so read after the last ')'.
		s := string(b)
		if i := strings.LastIndexByte(s, ')'); i >= 0 {
			if f := strings.Fields(s[i+1:]); len(f) > 1 && f[1] == me {
				return true
			}
		}
	}
	return false
}

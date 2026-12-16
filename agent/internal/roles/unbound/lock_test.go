package unbound

import (
	"bufio"
	"os/exec"
	"testing"
)

// holdLock takes a POSIX write lock from ANOTHER process (locks of one process never conflict with themselves), as dpkg does.
func holdLock(t *testing.T, path string) {
	cmd := exec.Command("python3", "-c", "import fcntl,sys,time\nf=open(sys.argv[1],'r+')\nfcntl.lockf(f,fcntl.LOCK_EX)\nprint('locked',flush=True)\ntime.sleep(60)", path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if l, _ := bufio.NewReader(out).ReadString('\n'); l != "locked\n" {
		t.Fatalf("lock helper: %q", l)
	}
}

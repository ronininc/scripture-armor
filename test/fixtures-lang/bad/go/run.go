package main
import "os/exec"
func main() {
	exec.Command("/bin/sh", "-c", os.Args[1]).Run()
	syscall.Exec("/bin/sh", nil, nil)
}

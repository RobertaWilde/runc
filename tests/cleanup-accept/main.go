package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: cleanup-helper <hold|oom|zombie>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "child":
		os.Exit(0)
	case "hold":
		if len(os.Args) > 2 && os.Args[2] == "zombie-child" {
			_, err := forkSelf()
			if err != nil {
				panic(err)
			}
		}
		fmt.Printf("cleanup-helper hold pid=%d\n", os.Getpid())
		fmt.Fprintln(os.Stdout, "READY")
		_ = os.Stdout.Sync()
		time.Sleep(30 * time.Minute)
	case "oom":
		fmt.Printf("cleanup-helper oom pid=%d allocating\n", os.Getpid())
		_ = os.Stdout.Sync()
		var chunks [][]byte
		for i := 0; i < 256; i++ {
			b := make([]byte, 1<<20)
			for j := range b {
				b[j] = byte(i + j)
			}
			chunks = append(chunks, b)
			runtime.KeepAlive(chunks)
			time.Sleep(20 * time.Millisecond)
		}
		fmt.Println("allocation survived")
		time.Sleep(time.Minute)
	case "zombie":
		pid, err := forkSelf()
		if err != nil {
			panic(err)
		}
		fmt.Printf("spawned exiting child=%d; parent=%d\n", pid, os.Getpid())
		_ = os.Stdout.Sync()
		time.Sleep(30 * time.Minute)
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", os.Args[1])
		os.Exit(2)
	}
}

func forkSelf() (int, error) {
	return syscall.ForkExec("/proc/self/exe", []string{"cleanup-helper", "child"}, &syscall.ProcAttr{
		Files: []uintptr{0, 1, 2},
	})
}

package main

import "golang.org/x/sys/unix"

func hardenPrivateProcess() error {
	if e := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); e != nil {
		return e
	}
	var limit unix.Rlimit
	if e := unix.Getrlimit(unix.RLIMIT_CORE, &limit); e != nil {
		return e
	}
	if limit.Cur != 0 || limit.Max != 0 {
		return unix.EPERM
	}
	return nil
}

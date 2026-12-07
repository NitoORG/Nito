package main

import "golang.org/x/sys/unix"

func hardenPrivateProcess() error {
	if e := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); e != nil {
		return e
	}
	if e := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); e != nil {
		return e
	}
	var limit unix.Rlimit
	if e := unix.Getrlimit(unix.RLIMIT_CORE, &limit); e != nil {
		return e
	}
	dumpable, e := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if e != nil {
		return e
	}
	if limit.Cur != 0 || limit.Max != 0 || dumpable != 0 {
		return unix.EPERM
	}
	return nil
}

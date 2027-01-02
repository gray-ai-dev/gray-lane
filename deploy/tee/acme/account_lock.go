package main

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
)

// How long a run waits for another to have read or registered the account, and how often it asks. A registration is a
// few requests to the CA.
var (
	accountLockWait  = 2 * time.Minute
	accountLockEvery = 100 * time.Millisecond
)

// lockAccount locks the account's directory, and returns what unlocks it (once; later calls do nothing). The kernel holds
// the lock for the open directory, so it ends with its process and leaves nothing behind. A run that does not get it
// fails, and never goes on without it: an EAB registers one account only.
func lockAccount(dir string) (func(), error) {
	if err := secureDir(dir); err != nil {
		return nil, err
	}
	file, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("open the account's directory: %w", err)
	}
	for until := time.Now().Add(accountLockWait); ; time.Sleep(accountLockEvery) {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return sync.OnceFunc(func() { _ = file.Close() }), nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = file.Close()
			return nil, fmt.Errorf("lock the account: %w", err)
		}
		if time.Now().After(until) {
			_ = file.Close()
			return nil, fmt.Errorf("another run has held the account in %s for %s", dir, accountLockWait)
		}
	}
}

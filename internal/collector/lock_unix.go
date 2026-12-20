//go:build !windows

package collector

import (
	"fmt"
	"os"
	"syscall"
)

func LockCheckpoint(state string) (*os.File, error) {
	lock, err := os.OpenFile(state+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("lock checkpoint: %w", err)
	}
	return lock, nil
}

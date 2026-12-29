package prgate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// The state file is written by a poll and by `block` and `unblock`, which may run at once. Each writer holds the lock
// file while it reads and writes, and a poll keeps the blocks that are on disk.

const (
	// staleLock is the age at which a lock is taken to be left over by a process that stopped. A holder reads and writes
	// one small file.
	staleLock = time.Minute
	lockWait  = 10 * time.Millisecond
)

func withLock(path string, do func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("prgate: state folder: %w", err)
	}
	lock := path + ".lock"
	for deadline := time.Now().Add(2 * staleLock); ; {
		file, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: beside the state file the operator names
		if err == nil {
			_ = file.Close()
			break
		}
		if info, serr := os.Stat(lock); serr == nil && time.Since(info.ModTime()) > staleLock {
			_ = os.Remove(lock)
			continue
		}
		// Windows may answer "access denied" while a lock is being removed, so every failure is tried again.
		if time.Now().After(deadline) {
			return fmt.Errorf("prgate: lock the state file: %w", err)
		}
		time.Sleep(lockWait)
	}
	defer func() { _ = os.Remove(lock) }()
	return do()
}

// SetBlocked blocks or unblocks a login in the state file.
func SetBlocked(path, login string, blocked bool) error {
	return withLock(path, func() error {
		state, err := LoadState(path)
		if err != nil {
			return err
		}
		state.Author(login).Blocked = blocked
		return state.Save(path)
	})
}

// takeBlocks copies the blocks of the state file into s. The file is the authority on who is blocked.
func (s *State) takeBlocks(path string) error {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	disk, err := LoadState(path)
	if err != nil {
		return err
	}
	for login, author := range disk.Authors {
		s.Author(login).Blocked = author.Blocked
	}
	return nil
}

// saveKeepingBlocks saves a poll's state without undoing a block made while it ran.
func (s *State) saveKeepingBlocks(path string) error {
	return withLock(path, func() error {
		if err := s.takeBlocks(path); err != nil {
			return err
		}
		return s.Save(path)
	})
}

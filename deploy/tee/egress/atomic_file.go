package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// writeFileAtomic writes data beside path inside a kernel-confined os.Root and renames it into place,
// so a reader sees the old file or the whole new one, and a symlink at path or directory traversal cannot escape.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	base := filepath.Base(path)
	if base == "" || base == "." || base == ".." || strings.ContainsRune(base, os.PathSeparator) {
		return fmt.Errorf("atomic write: invalid target filename %q", path)
	}
	dir := filepath.Dir(path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	var suffix [12]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmpName := ".tmp-" + hex.EncodeToString(suffix[:])
	tmp, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmpName) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if fi, err := root.Lstat(base); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("atomic write: refusing to replace symlink %q", base)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("atomic write: refusing to replace non-regular file %q", base)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := root.Rename(tmpName, base); err != nil {
		return err
	}
	if df, err := os.Open(dir); err == nil {
		errSync := df.Sync()
		_ = df.Close()
		if errSync != nil && !errors.Is(errSync, syscall.EINVAL) && !errors.Is(errSync, syscall.ENOTSUP) {
			return errSync
		}
	}
	return nil
}

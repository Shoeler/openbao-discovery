// Package privatefile creates the output files and directories of the
// discovery tool so that they are readable by the current user only and so
// that a symbolic link placed in the output location cannot redirect a write
// to another file.
//
// The report describes a production system in detail. On a shared machine
// (a jump host, for example) another user must neither be able to read it
// nor be able to make the tool overwrite a file of the person who runs it.
//
// The package uses only the Go standard library. The parts that differ
// between operating systems (the O_NOFOLLOW flag and file ownership) are in
// files with build tags; on Windows, where neither exists in this form, the
// checks that remain are the Lstat-based ones in this file.
package privatefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Create opens path for writing with owner-only permissions and returns the
// file.
//
// With exclusive set the file must not exist yet (O_EXCL); this is used in a
// directory the tool has just created, where any existing entry would have
// been put there by someone else. Without it an existing regular file is
// truncated, so that a rerun into the same private directory works.
//
// In both cases a symbolic link at path is refused, as is anything else
// that is not a regular file. The link is refused twice: by an Lstat check,
// which gives a clear error message on every operating system, and by
// O_NOFOLLOW where the operating system has it, which closes the gap
// between the check and the open. After opening, the open file is compared
// with what Lstat sees at the path, which catches a swap on systems without
// O_NOFOLLOW.
func Create(path string, exclusive bool) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil {
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			return nil, fmt.Errorf("%s is a symbolic link; refusing to write through it", path)
		case !info.Mode().IsRegular():
			return nil, fmt.Errorf("%s exists and is not a regular file", path)
		case exclusive:
			return nil, fmt.Errorf("%s already exists in a directory that was just created", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	flags := os.O_CREATE | os.O_WRONLY | noFollow
	if exclusive {
		flags |= os.O_EXCL
	}
	// The file is truncated only after it is known to be the right one.
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening %s without following symbolic links: %w", path, err)
	}
	opened, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	onDisk, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, onDisk) || !opened.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s changed while it was being opened; refusing to write to it", path)
	}
	// The mode given to OpenFile applies only to a new file; an existing
	// file with wider permissions is tightened before anything is written.
	if err := f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		f.Close()
		return nil, err
	}
	if err := f.Truncate(0); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// PrepareDir makes sure dir exists as a private directory of the current
// user and reports whether it was created by this call.
//
// An existing directory is accepted only when it is a real directory (not a
// symbolic link), belongs to the current user and is not accessible to
// anyone else. The tool does not change the permissions of a directory it
// did not create.
//
// When checkParent is set, the directory above dir is checked or created as
// well. This is used for the default output location, whose parent
// (./bao-discovery-output) is chosen by the tool rather than by the
// operator: a parent that another user owns or may write to would let that
// user prepare the place the report is about to be written to.
func PrepareDir(dir string, checkParent bool) (created bool, err error) {
	if checkParent {
		parent := filepath.Dir(dir)
		info, err := os.Lstat(parent)
		switch {
		case errors.Is(err, os.ErrNotExist):
			if err := os.Mkdir(parent, 0o700); err != nil {
				return false, fmt.Errorf("creating %s: %w", parent, err)
			}
		case err != nil:
			return false, fmt.Errorf("checking %s: %w", parent, err)
		case info.Mode()&os.ModeSymlink != 0:
			return false, fmt.Errorf("%s is a symbolic link; choose an output directory with -output-dir", parent)
		case !info.IsDir():
			return false, fmt.Errorf("%s exists and is not a directory", parent)
		case !ownedByCurrentUser(info):
			return false, fmt.Errorf("%s belongs to another user; choose an output directory with -output-dir", parent)
		case runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0:
			return false, fmt.Errorf("%s is writable by other users (mode %04o); run \"chmod go-w %s\" or choose an output directory with -output-dir",
				parent, info.Mode().Perm(), parent)
		}
	}

	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return false, fmt.Errorf("creating output directory: %w", err)
		}
		// Mkdir, unlike MkdirAll, fails when something appeared at the path
		// in the meantime, so "created" really means created here.
		if err := os.Mkdir(dir, 0o700); err != nil {
			return false, fmt.Errorf("creating output directory: %w", err)
		}
		// Be explicit about the mode: the umask could have narrowed it.
		return true, os.Chmod(dir, 0o700)
	case err != nil:
		return false, fmt.Errorf("checking output directory: %w", err)
	case info.Mode()&os.ModeSymlink != 0:
		return false, fmt.Errorf("output path %s is a symbolic link; name the directory itself", dir)
	case !info.IsDir():
		return false, fmt.Errorf("output path %s exists and is not a directory", dir)
	case !ownedByCurrentUser(info):
		return false, fmt.Errorf("output directory %s belongs to another user; choose a new directory with -output-dir", dir)
	case runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0:
		return false, fmt.Errorf("output directory %s already exists and is accessible to other users (mode %04o). "+
			"Run \"chmod 700 %s\" or choose a new directory with -output-dir", dir, info.Mode().Perm(), dir)
	}
	return false, nil
}

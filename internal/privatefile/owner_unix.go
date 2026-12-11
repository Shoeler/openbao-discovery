//go:build unix

package privatefile

import (
	"os"
	"syscall"
)

// noFollow makes open(2) fail when the last path element is a symbolic link.
const noFollow = syscall.O_NOFOLLOW

// ownedByCurrentUser reports whether the file belongs to the user the tool
// runs as. When the owner cannot be determined the answer is false.
func ownedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

//go:build !unix

package privatefile

import "os"

// noFollow is zero on operating systems without O_NOFOLLOW (Windows). The
// Lstat checks in Create still refuse a symbolic link there.
const noFollow = 0

// ownedByCurrentUser always reports true on operating systems where file
// ownership is not expressed as a numeric user ID (Windows). Access there is
// governed by the access control list the directory inherits from its
// parent; the documentation tells Windows users to choose an output
// directory inside their own profile.
func ownedByCurrentUser(os.FileInfo) bool { return true }

package privatefile

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCreateRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symbolic links needs a privilege on Windows")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "report.json")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	for _, exclusive := range []bool{false, true} {
		f, err := Create(link, exclusive)
		if err == nil {
			f.Close()
			t.Fatalf("Create(exclusive=%t) followed a symbolic link", exclusive)
		}
	}
	// A dangling link must not be used to create its target either.
	dangling := filepath.Join(dir, "report.md")
	target := filepath.Join(dir, "created-through-link")
	if err := os.Symlink(target, dangling); err != nil {
		t.Fatal(err)
	}
	if f, err := Create(dangling, false); err == nil {
		f.Close()
		t.Error("Create followed a dangling symbolic link")
	}
	if _, err := os.Stat(target); err == nil {
		t.Error("the target of a dangling link was created")
	}
	if got, _ := os.ReadFile(victim); string(got) != "precious" {
		t.Errorf("the link target was modified: %q", got)
	}
}

func TestCreateModesAndExclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "requests.log")
	if err := os.WriteFile(path, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if f, err := Create(path, true); err == nil {
		f.Close()
		t.Error("exclusive Create accepted an existing file")
	}
	f, err := Create(path, false)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("new")
	f.Close()
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Errorf("existing file was not truncated: %q", got)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode is %04o, want 0600", info.Mode().Perm())
	}
	if f, err := Create(filepath.Join(dir, "subdir-as-file"), false); err == nil {
		f.Close()
	}
	if err := os.Mkdir(filepath.Join(dir, "adir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if f, err := Create(filepath.Join(dir, "adir"), false); err == nil {
		f.Close()
		t.Error("Create accepted a directory")
	}
}

func TestPrepareDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits and symbolic links differ on Windows")
	}
	base := t.TempDir()

	fresh := filepath.Join(base, "fresh")
	created, err := PrepareDir(fresh, false)
	if err != nil || !created {
		t.Fatalf("fresh directory: created=%t err=%v", created, err)
	}
	if info, _ := os.Stat(fresh); info.Mode().Perm() != 0o700 {
		t.Errorf("fresh directory has mode %04o", info.Mode().Perm())
	}
	if created, err := PrepareDir(fresh, false); err != nil || created {
		t.Errorf("existing private directory: created=%t err=%v", created, err)
	}

	open := filepath.Join(base, "open")
	os.Mkdir(open, 0o755)
	os.Chmod(open, 0o755)
	if _, err := PrepareDir(open, false); err == nil || !strings.Contains(err.Error(), "accessible to other users") {
		t.Errorf("a directory with mode 0755 must be refused, got %v", err)
	}

	link := filepath.Join(base, "link")
	os.Symlink(fresh, link)
	if _, err := PrepareDir(link, false); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("a symbolic link as output directory must be refused, got %v", err)
	}

	// The default location: the parent is checked as well.
	writable := filepath.Join(base, "bao-discovery-output")
	os.Mkdir(writable, 0o777)
	os.Chmod(writable, 0o777)
	if _, err := PrepareDir(filepath.Join(writable, "run1"), true); err == nil || !strings.Contains(err.Error(), "writable by other users") {
		t.Errorf("a world-writable parent must be refused, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(writable, "run1")); err == nil {
		t.Error("the run directory was created below a refused parent")
	}
	os.Chmod(writable, 0o755)
	if created, err := PrepareDir(filepath.Join(writable, "run1"), true); err != nil || !created {
		t.Errorf("a parent that only the owner may write to is acceptable: created=%t err=%v", created, err)
	}
	linkedParent := filepath.Join(base, "linked-parent")
	os.Symlink(writable, linkedParent)
	if _, err := PrepareDir(filepath.Join(linkedParent, "run2"), true); err == nil {
		t.Error("a symbolic link as default parent must be refused")
	}
	missingParent := filepath.Join(base, "new-parent", "run")
	if created, err := PrepareDir(missingParent, true); err != nil || !created {
		t.Errorf("missing parent: created=%t err=%v", created, err)
	}
	if info, _ := os.Stat(filepath.Dir(missingParent)); info.Mode().Perm() != 0o700 {
		t.Errorf("created parent has mode %04o", info.Mode().Perm())
	}
}

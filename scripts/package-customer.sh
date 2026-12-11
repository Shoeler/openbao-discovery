#!/usr/bin/env bash
#
# package-customer.sh - build the bundle that is sent to a customer.
#
# The full repository contains two things:
#
#   1. The read-only discovery tool (bao-discovery).
#   2. A test lab: a kind cluster, a seeder that WRITES test data, and the
#      scripts that drive them.
#
# A customer only needs the first. This script assembles a self-contained
# source bundle with just the discovery tool, its documentation, the
# least-privilege policy, and a small Makefile. Nothing that can write to a
# cluster is included.
#
# How the file list is chosen
# ---------------------------
# The Go packages are not listed by hand. The script asks the Go toolchain
# which packages the discovery binary actually depends on
# (`go list -deps ./cmd/bao-discovery`) and copies exactly those. This keeps
# the bundle correct when packages are added or renamed, and it makes it
# impossible for the seeder to be included by accident: if the discovery tool
# ever imported the seeder, the guard at the end of this script would fail.
#
# The bundle is then proven to be self-contained: it is vetted, tested, and
# built from inside the staging directory, in isolation from this repository.
#
# Usage:
#   scripts/package-customer.sh              # version from git, or "dev"
#   VERSION=1.2.0 scripts/package-customer.sh
#
# Output (under dist/):
#   bao-discovery-<version>/                 staged bundle (inspect this)
#   bao-discovery-<version>.tar.gz           the file to send
#   bao-discovery-<version>.tar.gz.sha256    checksum to send alongside it

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MAIN_PKG="./cmd/bao-discovery"

# Documentation shipped to the customer. Lab documentation is deliberately
# absent. Paths are relative to the repository root.
CUSTOMER_DOCS=(
  "docs/WHAT_IS_COLLECTED.md"
  "docs/REPORT_FORMAT.md"
)

# Paths that must never appear in the bundle. Checked after staging.
FORBIDDEN_PATTERNS=(
  "lab"
  "bao-seed"
  "internal/seed"
  "CLAUDE.md"
  ".state"
  ".git"
)

step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '[OK]   %s\n' "$*"; }
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }

# sha256 of a file, portable between macOS (shasum) and Linux (sha256sum).
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# --------------------------------------------------------------------------
step "Checking prerequisites"
command -v go  >/dev/null 2>&1 || fail "Go is not installed or not on PATH."
command -v tar >/dev/null 2>&1 || fail "tar is not installed or not on PATH."
[ -f go.mod ] || fail "go.mod not found. Run this script from the repository."
[ -d "$MAIN_PKG" ] || fail "$MAIN_PKG not found."
[ -f customer/README.md ] || fail "customer/README.md not found."
[ -f customer/Makefile ]  || fail "customer/Makefile not found."
ok "Prerequisites present"

# --------------------------------------------------------------------------
# Version: explicit VERSION wins, then a git description, then "dev".
if [ -z "${VERSION:-}" ]; then
  VERSION="$(git describe --tags --always --dirty 2>/dev/null || true)"
  VERSION="${VERSION:-dev}"
fi
# The version becomes part of a directory and file name; keep it tame.
case "$VERSION" in
  *[!A-Za-z0-9._+-]*) fail "VERSION '$VERSION' contains characters that are unsafe in a file name." ;;
esac

BUNDLE_NAME="bao-discovery-${VERSION}"
DIST_DIR="$REPO_ROOT/dist"
STAGE="$DIST_DIR/$BUNDLE_NAME"
TARBALL="$DIST_DIR/$BUNDLE_NAME.tar.gz"

step "Staging bundle $BUNDLE_NAME"
# Only this bundle's own staging directory and tarball are replaced.
rm -rf "$STAGE" "$TARBALL" "$TARBALL.sha256"
mkdir -p "$STAGE"

# --------------------------------------------------------------------------
step "Resolving the Go packages the discovery tool depends on"
MODULE="$(go list -m)"

# Every non-standard-library dependency, as "importpath<TAB>directory".
DEPS="$(go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{"\t"}}{{.Dir}}{{end}}' "$MAIN_PKG")"
[ -n "$DEPS" ] || fail "go list returned no packages for $MAIN_PKG."

while IFS=$'\t' read -r import_path dir; do
  [ -n "$import_path" ] || continue

  # The tool promises "standard library only". A dependency outside this
  # module would break that promise, so refuse to package it.
  case "$import_path" in
    "$MODULE"|"$MODULE"/*) ;;
    *) fail "Third-party dependency found: $import_path. The customer bundle must use the standard library only." ;;
  esac

  rel="${dir#"$REPO_ROOT"/}"
  mkdir -p "$STAGE/$rel"

  # Copy the files that sit directly in the package directory (sources and
  # tests). Subdirectories are separate packages and are copied only if they
  # are dependencies themselves, except testdata, which belongs to the package.
  find "$dir" -maxdepth 1 -type f \( -name '*.go' -o -name '*.md' \) -exec cp {} "$STAGE/$rel/" \;
  if [ -d "$dir/testdata" ]; then
    cp -R "$dir/testdata" "$STAGE/$rel/"
  fi
  ok "package $rel"
done <<< "$DEPS"

# --------------------------------------------------------------------------
step "Adding module file, policy, documentation, and Makefile"
cp go.mod "$STAGE/"
[ -f go.sum ] && cp go.sum "$STAGE/"   # absent while the tool has no dependencies
[ -f LICENSE ] && cp LICENSE "$STAGE/"

[ -d policies ] || fail "policies/ directory not found."
cp -R policies "$STAGE/"

mkdir -p "$STAGE/docs"
for doc in "${CUSTOMER_DOCS[@]}"; do
  [ -f "$doc" ] || fail "Expected customer document $doc is missing."
  cp "$doc" "$STAGE/docs/"
done

cp customer/README.md "$STAGE/README.md"
cp customer/Makefile  "$STAGE/Makefile"
printf '%s\n' "$VERSION" > "$STAGE/VERSION"
ok "Supporting files added"

# --------------------------------------------------------------------------
step "Checking that nothing lab-related or write-capable was included"
for pattern in "${FORBIDDEN_PATTERNS[@]}"; do
  # Match the pattern as a whole path component anywhere in the bundle.
  if (cd "$STAGE" && find . -name "$(basename "$pattern")" | grep -q .); then
    fail "Forbidden path '$pattern' found in the bundle."
  fi
done
# Documentation must not send the customer to files they did not receive.
# Links are resolved relative to the file that contains them.
while IFS= read -r md; do
  md_dir="$(dirname "$md")"
  while IFS= read -r link; do
    [ -n "$link" ] || continue
    target="${link%%#*}"
    [ -n "$target" ] || continue
    case "$target" in http://*|https://*|mailto:*) continue ;; esac
    [ -e "$md_dir/$target" ] || fail "$(basename "$md") links to '$link', which is not in the bundle."
  done < <(grep -o '](\([^)]*\))' "$md" | sed 's/^](//; s/)$//' || true)
done < <(find "$STAGE" -name '*.md')
ok "Bundle contains only the discovery tool; all documentation links resolve"

# --------------------------------------------------------------------------
step "Verifying the bundle in isolation (vet, test, build)"
# GOFLAGS=-mod=mod is not needed: there are no dependencies to resolve.
# GOWORK=off makes sure a workspace file higher up cannot leak in.
(
  cd "$STAGE"
  export GOWORK=off
  UNFORMATTED="$(gofmt -l .)"
  [ -z "$UNFORMATTED" ] || fail "gofmt reports unformatted files: $UNFORMATTED"
  go vet ./...
  go test ./...
  make build >/dev/null 2>&1
  ./bin/bao-discovery -version
  # The customer redirects "make policy" and "make static-policy" into a
  # file and loads that file as a policy. The output must therefore be the
  # policy and nothing else: no build command, no "[OK]" line. The check
  # runs make without -s on purpose, exactly as the README tells the
  # customer to, and accepts only comment lines and path stanzas.
  for target in static-policy paths; do
    make "$target" > "policy-check.out" 2> /dev/null || fail "make $target failed in the staged bundle"
    if grep -n -E '^(go build|\[OK\]|make)' policy-check.out >/dev/null; then
      fail "make $target writes build output to standard output; a redirected file would not be usable"
    fi
    if [ "$target" = "static-policy" ]; then
      BAD="$(grep -v -E '^[[:space:]]*(#.*)?$|^path "[^"]+" \{$|^  capabilities = \[("(read|list|sudo)"(, )?)+\]$|^\}$' policy-check.out || true)"
      [ -z "$BAD" ] || fail "make static-policy printed lines that are not policy text: $BAD"
      STANZAS="$(grep -c '^path "' policy-check.out)"
      [ "$STANZAS" -ge 30 ] || fail "make static-policy printed only $STANZAS path stanzas"
      cmp -s policy-check.out policies/bao-discovery.hcl || fail "make static-policy output differs from policies/bao-discovery.hcl"
    fi
  done
  rm -f policy-check.out
  make clean >/dev/null
)
ok "Bundle vets, tests, and builds on its own"

# --------------------------------------------------------------------------
step "Writing manifest and archive"
# MANIFEST.sha256 lets the customer confirm no file changed in transit:
#   shasum -a 256 -c MANIFEST.sha256      (or: sha256sum -c MANIFEST.sha256)
(
  cd "$STAGE"
  find . -type f ! -name MANIFEST.sha256 | LC_ALL=C sort | while IFS= read -r f; do
    printf '%s  %s\n' "$(sha256_of "$f")" "$f"
  done > MANIFEST.sha256
)

# The archive must not carry the user and group names of whoever built it:
# they are of no use to the customer and disclose a local account name. Every
# entry is recorded as owned by uid 0 and gid 0, with no names. The option
# spelling differs between bsdtar (macOS) and GNU tar (most Linux systems).
case "$(tar --version 2>/dev/null)" in
  *bsdtar*)   TAR_OWNER_FLAGS="--uid 0 --gid 0 --uname= --gname=" ;;
  *"GNU tar"*) TAR_OWNER_FLAGS="--owner=0 --group=0 --numeric-owner" ;;
  *) fail "Unrecognized tar implementation; cannot strip the owner from the archive. Use bsdtar or GNU tar." ;;
esac

# COPYFILE_DISABLE stops macOS tar from adding "._" resource-fork files.
# TAR_OWNER_FLAGS is left unquoted on purpose so that it splits into options.
# shellcheck disable=SC2086
COPYFILE_DISABLE=1 tar -C "$DIST_DIR" $TAR_OWNER_FLAGS -czf "$TARBALL" "$BUNDLE_NAME"

# Confirm the result rather than trust the options: list the archive and fail
# if any entry shows an owner other than 0/0. bsdtar prints the owner and the
# group as two fields ("0 0"), GNU tar as one ("0/0").
OWNED="$(tar -tzvf "$TARBALL" | awk '!(($3 == "0" && $4 == "0") || $2 == "0/0")' | head -n 5)"
[ -z "$OWNED" ] || fail "Archive entries still carry an owner:
$OWNED"
(cd "$DIST_DIR" && printf '%s  %s\n' "$(sha256_of "$BUNDLE_NAME.tar.gz")" "$BUNDLE_NAME.tar.gz" > "$BUNDLE_NAME.tar.gz.sha256")
ok "Archive written"

# --------------------------------------------------------------------------
FILE_COUNT="$(find "$STAGE" -type f | wc -l | tr -d ' ')"
cat <<EOF

Customer bundle ready.

  Version:        $VERSION
  Files:          $FILE_COUNT
  Staged copy:    $STAGE
  Send this:      $TARBALL
  And this:       $TARBALL.sha256

Review the staged copy before sending. The customer starts with README.md.
EOF

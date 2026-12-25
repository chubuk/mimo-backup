#!/usr/bin/env bash
# Local fallback for .github/workflows/linux-deb.yml: build deb packages
# without CI (same layout, same control file). The primary path is CI —
# this is for when runners are unavailable.
#
# Usage:
#   scripts/build-deb.sh VERSION [amd64|arm64|all]     # default: all
#   SKIP_TESTS=1 scripts/build-deb.sh VERSION amd64    # skip go test
#
# Upload to a release (CI normally does this; classic PAT with repo scope):
#   TOKEN=$(cat ~/.config/ghcr_token)  # or any PAT
#   for f in dist/mimo-backup_*_amd64.deb dist/mimo-backup_*_arm64.deb \
#            dist/mimo-backup-linux-amd64 dist/mimo-backup-linux-arm64; do
#     curl -s -X POST -H "Authorization: token $TOKEN" \
#       -H "Content-Type: application/octet-stream" \
#       --data-binary @"$f" \
#       "https://uploads.github.com/repos/chubuk/mimo-backup/releases/tags/vVERSION/assets?name=$(basename "$f")"
#   done
set -euo pipefail

VERSION="${1:?usage: scripts/build-deb.sh VERSION [amd64|arm64|all]}"
ARCH="${2:-all}"

if [ ! -f go.mod ]; then
	echo "run from the repo root" >&2
	exit 1
fi
case "$ARCH" in
amd64 | arm64) ;;
all) ARCH="amd64 arm64" ;;
*) echo "unknown arch: $ARCH (amd64|arm64|all)" >&2 ;;
esac

if [ "${SKIP_TESTS:-0}" != "1" ]; then
	MIMO_BACKUP_SKIP_PROC_GATE=1 go test ./...
fi

mkdir -p dist
for a in $ARCH; do
	ROOT="debroot-$a"
	mkdir -p "$ROOT/DEBIAN" \
		"$ROOT/usr/local/bin" \
		"$ROOT/usr/local/share/bash-completion/completions" \
		"$ROOT/usr/local/share/doc/mimo-backup"
	CGO_ENABLED=0 GOOS=linux GOARCH="$a" go build \
		-ldflags="-s -w -X main.version=$VERSION" \
		-o "dist/mimo-backup-linux-$a" ./cmd/mimo-backup
	cp "dist/mimo-backup-linux-$a" "$ROOT/usr/local/bin/mimo-backup"
	cp completion/bash/mimo-backup "$ROOT/usr/local/share/bash-completion/completions/"
	cp README.md SPEC.md CHANGELOG.md LICENSE "$ROOT/usr/local/share/doc/mimo-backup/"
	{
		printf 'Package: mimo-backup\n'
		printf 'Version: %s\n' "$VERSION"
		printf 'Section: utils\n'
		printf 'Priority: optional\n'
		printf 'Architecture: %s\n' "$a"
		printf 'Maintainer: Vlad Chubuk <chubuk@gmail.com>\n'
		printf 'Installed-Size: %s\n' "$(du -sk "$ROOT/usr" | cut -f1)"
		printf 'Recommends: bash-completion\n'
		printf 'Homepage: https://github.com/chubuk/mimo-backup\n'
		printf 'Description: Full backup and migration of the MiMoCode environment\n'
		printf ' Backup/restore of sessions, memory, settings, skills and\n'
		printf ' projects between Linux machines via an archive on a USB drive.\n'
		printf ' Encrypted containers, per-file sha256 verification, rollback\n'
		printf ' of restores with generations, three-way DB merge on restore.\n'
	} > "$ROOT/DEBIAN/control"
	dpkg-deb --root-owner-group --build "$ROOT" "dist/mimo-backup_${VERSION}_${a}.deb"
	dpkg-deb --info "dist/mimo-backup_${VERSION}_${a}.deb" | head -10
	rm -rf "$ROOT"
done
echo "готово:" && ls -lh dist/*.deb dist/mimo-backup-linux-*

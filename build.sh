#!/bin/sh
# Build everything shoossh ships, as the release workflow does:
#   - go vet (Linux and Windows) and the tests
#   - the Debian packages, with dpkg-buildpackage from debian/
#   - the Windows installer (packaging/windows/build.sh)
#   - plain Linux binaries, dist/shoossh-<version>-linux-<arch>
#     and dist/shoossh-verifier-<version>-linux-<arch>
#   - dist/SHA256SUMS over all of them
#
# Usage: ./build.sh [--no-tests] [architecture...]
#   architectures are Debian names, default: amd64 arm64. The first is
#   built natively (with the architecture-independent packages); the
#   others are cross-built.
# Needs Go, wixl and the build dependencies in debian/control (Debian: apt
# install dpkg-dev debhelper config-package-dev wixl golang-1.26-go); no
# root. DPKG_BUILDPACKAGE_OPTS adds options to dpkg-buildpackage, such as
# -d to skip its build-dependency check.
#
# The version is debian/changelog's, for every part; VERSION overrides it
# for the Windows installer and Linux binaries, not the Debian packages.
# dpkg-buildpackage writes to the directory above this one; the packages
# are moved from there to dist/. SHA256SUMS lists only what this run
# built, not older files left in dist/.
set -eu
cd "$(dirname "$0")"

tests=yes
if [ "${1:-}" = --no-tests ]; then
	tests=no
	shift
fi
[ $# -gt 0 ] || set -- amd64 arm64

missing=
for tool in go dpkg-buildpackage dpkg-parsechangelog "${WIXL:-wixl}"; do
	command -v "$tool" >/dev/null || missing="$missing $tool"
done
if [ -n "$missing" ]; then
	echo "build.sh: missing:$missing (Debian: apt install golang dpkg-dev debhelper config-package-dev wixl)" >&2
	exit 1
fi

if [ "$tests" = yes ]; then
	echo "Vetting and testing..." >&2
	go vet ./...
	GOOS=windows go vet ./...
	go test -count=1 ./...
fi

debversion=$(dpkg-parsechangelog -S Version)
export VERSION=${VERSION:-$debversion}

mkdir -p dist
built=$(mktemp)
trap 'rm -f "$built" "$built.msi"' EXIT

# The tests ran above (or were skipped on purpose): not again in each build.
native=yes
for arch in "$@"; do
	if [ "$native" = yes ]; then
		# shellcheck disable=SC2086 # options are split on purpose
		DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage -us -uc -b -a"$arch" ${DPKG_BUILDPACKAGE_OPTS:-}
		native=no
	else
		# shellcheck disable=SC2086
		DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage -us -uc -B -a"$arch" -d ${DPKG_BUILDPACKAGE_OPTS:-}
	fi
done
for f in ../shoossh*_"$debversion"_*.deb; do
	[ -e "$f" ] || { echo "build.sh: dpkg-buildpackage made no packages" >&2; exit 1; }
	mv -f "$f" dist/
	echo "dist/$(basename "$f")" | tee -a "$built"
done
rm -f ../shoossh_"$debversion"_*.buildinfo ../shoossh_"$debversion"_*.changes

# No pipes here: plain sh would miss a build failing before a pipe.
packaging/windows/build.sh 2> "$built.msi" || { cat "$built.msi" >&2; exit 1; }
cat "$built.msi" >&2
grep '\.msi$' "$built.msi" | tail -n 1 >> "$built"

for arch in "$@"; do
	case "$arch" in
	armhf) goarch=arm; export GOARM=7 ;;
	i386) goarch=386 ;;
	*) goarch=$arch ;;
	esac
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath \
		-ldflags "-s -w -buildid= -X main.version=$VERSION" \
		-o "dist/shoossh-$VERSION-linux-$arch" ./cmd/shoossh
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath \
		-ldflags "-s -w -buildid= -X main.version=$VERSION" \
		-o "dist/shoossh-verifier-$VERSION-linux-$arch" ./cmd/shoossh-verifier
	echo "dist/shoossh-$VERSION-linux-$arch" | tee -a "$built"
	echo "dist/shoossh-verifier-$VERSION-linux-$arch" | tee -a "$built"
done

(cd dist && xargs -n 1 basename < "$built" | xargs sha256sum -- > SHA256SUMS)
echo "dist/SHA256SUMS" >&2

#!/bin/sh
#
# Install tssp from a GitHub release.
#
#   curl -fsSL https://github.com/drewlyton/tssp/releases/latest/download/install.sh | sh
#
#   # pin a version or choose a directory
#   curl -fsSL https://github.com/drewlyton/tssp/releases/latest/download/install.sh \
#     | sh -s -- --version 0.3.1 --dir "$HOME/.local/bin"
#
# Environment overrides:
#   TSSP_VERSION       version to install, without or with a leading v
#                      (default: the latest release)
#   TSSP_INSTALL_DIR   where to put the binary (default: /usr/local/bin when
#                      writable, otherwise ~/.local/bin)
#   TSSP_REPO          owner/name to install from (default: drewlyton/tssp)
#
set -eu

REPO="${TSSP_REPO:-drewlyton/tssp}"
VERSION="${TSSP_VERSION:-}"
# TSSP_INSTALL_DIR is the documented name; INSTALL_DIR is accepted because it
# is what most install snippets use.
INSTALL_DIR="${TSSP_INSTALL_DIR:-${INSTALL_DIR:-}}"

say() { printf '%s\n' "$*"; }
die() { printf 'tssp install: %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'EOF'
Install tssp from a GitHub release.

Usage:
  install.sh [--version VERSION] [--dir DIRECTORY]

Options:
  --version VERSION   release to install, e.g. 0.3.1 (default: latest)
  --dir DIRECTORY     install directory (default: /usr/local/bin when writable,
                      otherwise ~/.local/bin)
  -h, --help          show this help

Environment:
  TSSP_VERSION        same as --version
  TSSP_INSTALL_DIR    same as --dir
  TSSP_REPO           owner/name to install from (default: drewlyton/tssp)

Examples:
  curl -fsSL https://github.com/drewlyton/tssp/releases/latest/download/install.sh | sh
  curl -fsSL https://github.com/drewlyton/tssp/releases/latest/download/install.sh | sh -s -- --version 0.3.1
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--version)
		[ $# -ge 2 ] || die "--version needs a value"
		VERSION="$2"
		shift 2
		;;
	--version=*)
		VERSION="${1#*=}"
		shift
		;;
	--dir)
		[ $# -ge 2 ] || die "--dir needs a value"
		INSTALL_DIR="$2"
		shift 2
		;;
	--dir=*)
		INSTALL_DIR="${1#*=}"
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage >&2
		die "unknown argument: $1"
		;;
	esac
done

if command -v curl >/dev/null 2>&1; then
	fetch() { curl -fsSL "$1" -o "$2"; }
	fetch_stdout() { curl -fsSL "$1"; }
	has_curl=1
elif command -v wget >/dev/null 2>&1; then
	fetch() { wget -qO "$2" "$1"; }
	fetch_stdout() { wget -qO- "$1"; }
	has_curl=0
else
	die "curl or wget is required"
fi

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in
linux | darwin) ;;
*) die "unsupported operating system: $os (linux and macOS are supported)" ;;
esac

arch="$(uname -m)"
case "$arch" in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*) die "unsupported architecture: $arch (amd64 and arm64 are supported)" ;;
esac

if [ -z "$VERSION" ] || [ "$VERSION" = latest ]; then
	if [ "$has_curl" = 1 ]; then
		# Follow the /releases/latest redirect instead of using the API, so a
		# shared IP does not hit the unauthenticated API rate limit.
		latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
			"https://github.com/${REPO}/releases/latest")"
		VERSION="${latest_url##*/tag/v}"
	else
		VERSION="$(fetch_stdout "https://api.github.com/repos/${REPO}/releases/latest" |
			sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v\{0,1\}\([^"]*\)".*/\1/p' |
			head -n 1)"
	fi
	[ -n "$VERSION" ] || die "could not determine the latest release; set TSSP_VERSION"
fi
VERSION="${VERSION#v}"
case "$VERSION" in
*[!0-9A-Za-z.+-]*) die "invalid version: $VERSION" ;;
esac

if [ -z "$INSTALL_DIR" ]; then
	if [ -w /usr/local/bin ] 2>/dev/null; then
		INSTALL_DIR=/usr/local/bin
	else
		[ -n "${HOME:-}" ] || die "HOME is unset; pass --dir"
		INSTALL_DIR="${HOME}/.local/bin"
	fi
fi
case "$INSTALL_DIR" in
"~/"*) INSTALL_DIR="${HOME}/${INSTALL_DIR#\~/}" ;;
esac

mkdir -p "$INSTALL_DIR" || die "cannot create ${INSTALL_DIR}"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/tssp-install.XXXXXX")"
trap 'rm -rf "${tmp}"' 0 HUP INT TERM

archive="tssp_${VERSION}_${os}_${arch}.tar.gz"
base="https://github.com/${REPO}/releases/download/v${VERSION}"

say "installing tssp ${VERSION} (${os}/${arch})"
fetch "${base}/${archive}" "${tmp}/${archive}" ||
	die "download failed: ${base}/${archive}"
fetch "${base}/SHA256SUMS" "${tmp}/SHA256SUMS" ||
	die "checksum download failed: ${base}/SHA256SUMS"

if command -v sha256sum >/dev/null 2>&1; then
	sum_cmd="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
	sum_cmd="shasum -a 256"
else
	die "sha256sum or shasum is required to verify the download"
fi

# Match the archive name alone so this works with or without a ./, and with
# extra checksum lines for other platforms.
(
	cd "$tmp"
	grep "${archive}\$" SHA256SUMS | $sum_cmd -c - >/dev/null
) || die "checksum verification failed for ${archive}"

tar -xzf "${tmp}/${archive}" -C "$tmp" || die "could not extract ${archive}"
binary="${tmp}/tssp_${VERSION}_${os}_${arch}/tssp"
[ -f "$binary" ] || die "archive did not contain tssp"

if command -v install >/dev/null 2>&1; then
	install -m 0755 "$binary" "${INSTALL_DIR}/tssp"
else
	cp "$binary" "${INSTALL_DIR}/tssp"
	chmod 0755 "${INSTALL_DIR}/tssp"
fi

say "installed ${INSTALL_DIR}/tssp"
"${INSTALL_DIR}/tssp" --version

case ":${PATH}:" in
*":${INSTALL_DIR}:"*) ;;
*) say "note: ${INSTALL_DIR} is not on PATH; add it to invoke tssp without a path." ;;
esac
say "next: tssp --serve 3000"

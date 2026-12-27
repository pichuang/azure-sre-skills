#!/bin/sh
# Install, upgrade, or uninstall azops on macOS or Linux without administrator rights.
#
#   sh -c 'f="$(mktemp)" || exit; curl --proto "=https" --proto-redir "=https" -fsSLo "$f" https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.sh && sh "$f" "$@"; s=$?; rm -f "$f"; exit "$s"' install.sh
#
# The command downloads the installer to a new temporary file, runs it, and removes it. Add options at the
# end, such as --version 0.4.0 or --uninstall.
#
# Run it again to upgrade. It writes only to the install folder and the azops link in ~/.local/bin, and
# never edits shell startup files. scripts/install.ps1 does the same on Windows with the same options,
# messages, and exit codes: 1 failed, 2 invalid option, 3 unsupported platform, 4 release asset missing,
# 5 checksum. This is the one POSIX sh script in the repo because a new macOS or Linux machine has no
# .NET or PowerShell.
set -eu

# The braces make sh read the whole script before running any of it, so a partial download runs nothing.
{
repo="${AZOPS_REPO:-pichuang/azure-sre-skills}"
version="${AZOPS_VERSION:-latest}"
install_dir="${AZOPS_INSTALL_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/azops}"
bin_dir="$HOME/.local/bin"
# Base URL of the GitHub Releases tree: assets come from <base>/latest/download/<asset> or
# <base>/download/v<version>/<asset>. Override it for an HTTPS mirror.
base_url="${AZOPS_RELEASE_BASE_URL:-https://github.com/$repo/releases}"
# Seconds allowed for each download, redirects included.
timeout="${AZOPS_DOWNLOAD_TIMEOUT:-600}"
action=install
with_plugin=0
marker=.azops-install

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Installs the azops release for this OS and CPU, or upgrades it if it's already installed.

Options:
  --version <x.y.z|latest>  Release to install. Default: latest.
  --install-dir <dir>       Where to put azops. Default: ~/.local/share/azops.
  --with-plugin             Also install or update the azure-sre plugin with GitHub Copilot CLI.
  --uninstall               Remove azops.
  --help                    Show this help.

Environment: AZOPS_VERSION, AZOPS_INSTALL_DIR, AZOPS_REPO, AZOPS_RELEASE_BASE_URL,
AZOPS_DOWNLOAD_TIMEOUT (seconds for each download, default 600).
EOF
}

say() { printf '%s\n' "$*"; }
warn() { printf 'azops-install: warning: %s\n' "$*" >&2; }
die() { code="$1"; shift; printf 'azops-install: error: %s\n' "$*" >&2; exit "$code"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || die 2 "--version needs a value"; version="$2"; shift 2 ;;
    --install-dir) [ $# -ge 2 ] || die 2 "--install-dir needs a value"; install_dir="$2"; shift 2 ;;
    --with-plugin) with_plugin=1; shift ;;
    --uninstall) action=uninstall; shift ;;
    --help) usage; exit 0 ;;
    *) die 2 "unknown option: $1. Run with --help to list the options." ;;
  esac
done

case "$install_dir" in /*) ;; *) install_dir="$PWD/$install_dir" ;; esac
install_dir="${install_dir%/}"
link="$bin_dir/azops"
target="$install_dir/azops"

# A version, in the marker or in an archive's VERSION file: letters, digits, dots, plus signs, and
# hyphens, starting with a letter or a digit.
valid_version() {
  case "$1" in ''|[!0-9A-Za-z]*|*[!0-9A-Za-z.+-]*) return 1 ;; esac
}

# A release to install: x.y.z, then a prerelease part, then build metadata. The whole value is checked
# as bytes before its form is: grep reads one line at a time, so a line break, like any other character
# outside the list, is refused first.
release_version() (
  LC_ALL=C
  export LC_ALL
  case "$1" in ''|*[!0-9A-Za-z.+-]*) exit 1 ;; esac
  printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
)

# This installer created the folder only if the marker in it is a regular file, not a link or a folder,
# with the three lines the installer writes.
is_owned() {
  [ -f "$install_dir/$marker" ] && [ ! -L "$install_dir/$marker" ] || return 1
  [ "$(sed -n -e '1s/^version=..*/v/p' -e '2s/^rid=..*/r/p' -e '3s/^source=..*/s/p' -e '4s/.*/x/p' "$install_dir/$marker" 2>/dev/null | tr -d '\n')" = vrs ] || return 1
  valid_version "$(sed -n '1s/^version=//p' "$install_dir/$marker" 2>/dev/null)"
}

# Refuse to replace or delete a directory that this script didn't create.
check_owned() {
  if { [ -e "$install_dir" ] || [ -L "$install_dir" ]; } && ! is_owned; then
    if [ -d "$install_dir" ] && [ ! -L "$install_dir" ] && [ -z "$(ls -A "$install_dir")" ]; then
      return 0
    fi
    die 1 "$install_dir exists but wasn't created by this installer. Choose another --install-dir or remove it yourself."
  fi
}

if [ "$action" = uninstall ]; then
  check_owned
  # Remove the link only when it points at this install.
  if [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ]; then
    rm -f "$link"
    say "Removed $link"
  fi
  if is_owned; then
    rm -rf "$install_dir"
    say "Removed $install_dir"
  else
    say "azops isn't installed in $install_dir"
  fi
  say "The installer never changes PATH. If you added azops to PATH, remove that entry yourself."
  say "To remove the plugin too, run: copilot plugin uninstall azure-sre@pichuang"
  exit 0
fi

case "$version" in
  latest) tag=latest ;;
  *)
    release_version "${version#v}" ||
      die 2 "invalid --version $version; use x.y.z or latest"
    tag="v${version#v}"
    ;;
esac

case "$timeout" in
  ''|*[!0-9]*|0*|???????*) die 2 "AZOPS_DOWNLOAD_TIMEOUT must be a whole number of seconds, 1 or more" ;;
esac

# Downloads and their redirects use HTTPS. Plain HTTP is accepted only from this machine, for tests, and
# then without redirects: the host is exactly 127.0.0.1 or localhost, with an optional numeric port.
base_url="${base_url%/}"
case "$base_url" in
  https://*) protocols='=https'; redirects=10 ;;
  http://*)
    protocols='=http'; redirects=0
    local_url="${base_url#http://}"
    local_host="${local_url%%/*}"
    case "$local_host" in
      127.0.0.1|localhost) ;;
      127.0.0.1:*|localhost:*)
        case "${local_host#*:}" in ''|*[!0-9]*) die 2 "AZOPS_RELEASE_BASE_URL must start with https://" ;; esac ;;
      *) die 2 "AZOPS_RELEASE_BASE_URL must start with https://" ;;
    esac
    case "$local_url" in *[!A-Za-z0-9._~/:-]*) die 2 "AZOPS_RELEASE_BASE_URL must start with https://" ;; esac
    ;;
  *) die 2 "AZOPS_RELEASE_BASE_URL must start with https://" ;;
esac

os="${AZOPS_INSTALL_OS:-$(uname -s)}"
arch="${AZOPS_INSTALL_ARCH:-$(uname -m)}"
case "$os" in
  Darwin)
    os=osx
    # A shell running under Rosetta reports x86_64 on Apple silicon; install the native build.
    if [ -z "${AZOPS_INSTALL_ARCH:-}" ] && [ "$arch" = x86_64 ] &&
      [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
      arch=arm64
    fi
    ;;
  Linux)
    os=linux
    # musl's ldd names itself; glibc's prints "GNU libc". AZOPS_INSTALL_LIBC overrides the check.
    libc="${AZOPS_INSTALL_LIBC:-$( (ldd --version 2>&1 || true) | tr '[:upper:]' '[:lower:]')}"
    case "$libc" in *musl*)
      die 3 "musl-based Linux, such as Alpine, isn't supported. Use a glibc-based distribution." ;;
    esac
    ;;
  Windows*|MINGW*|MSYS*|CYGWIN*)
    die 3 "on Windows, use install.ps1: irm https://raw.githubusercontent.com/$repo/main/scripts/install.ps1 | iex" ;;
  *) die 3 "unsupported OS: $os. azops releases support macOS, Linux, and Windows." ;;
esac
case "$arch" in
  x86_64|amd64|AMD64) arch=x64 ;;
  arm64|aarch64|ARM64) arch=arm64 ;;
  *) die 3 "unsupported CPU architecture: $arch. azops releases support x64 and arm64." ;;
esac
rid="$os-$arch"
asset="azops-$rid.tar.gz"
if [ "$tag" = latest ]; then url="$base_url/latest/download/$asset"; else url="$base_url/download/$tag/$asset"; fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | awk '{print $NF}'
  else die 1 "no SHA256 tool found: install sha256sum, shasum, or openssl"; fi
}

# download <url> <file> <name>: stops with a clear message when the release lacks the file.
# wget isn't used, because not every version can keep redirects on HTTPS.
download() {
  command -v curl >/dev/null 2>&1 || die 1 "curl is required to download azops"
  # One time limit covers every attempt: a retry gets only the whole seconds that are left.
  started="$(date +%s)"
  left="$timeout"
  attempt=1
  while :; do
    http_status="$(curl -sSL --max-redirs "$redirects" --proto "$protocols" --proto-redir "$protocols" --max-time "$left" -o "$2" -w '%{http_code}' "$1" 2>/dev/null)" ||
      case "$http_status" in 3??) ;; *) http_status=000 ;; esac # a refused redirect is reported by its status
    # Try a busy or failing server up to three times.
    case "$http_status" in 408|429|5??) ;; *) break ;; esac
    [ "$attempt" -lt 3 ] || break
    attempt=$((attempt + 1))
    sleep 1
    left=$((started + timeout - $(date +%s) - 1))
    [ "$left" -gt 0 ] || { http_status=000; break; }
  done
  case "$http_status" in
    200) return 0 ;;
    404)
      if [ "$tag" = latest ]; then
        die 4 "the latest release has no $3 ($1). azops binaries may not be published yet. Check https://github.com/$repo/releases, pass --version for a release that has them, or build from source."
      fi
      die 4 "release $tag has no $3 ($1). Check that the version exists at https://github.com/$repo/releases and that it includes azops binaries." ;;
    000) die 1 "couldn't download $1. Check the network, proxy, and AZOPS_RELEASE_BASE_URL." ;;
    *) die 1 "downloading $1 returned HTTP $http_status" ;;
  esac
}

check_owned
parent="$(dirname "$install_dir")"
mkdir -p "$parent"
tmpdir="${TMPDIR:-/tmp}"
tmp="$(mktemp -d "${tmpdir%/}/azops-install.XXXXXX")"
stage=''
backup=''
# On any exit, put the previous version back if the new one isn't in place, then remove the work folders.
cleanup() {
  if [ -n "$backup" ] && [ -d "$backup/azops" ] && [ ! -e "$install_dir" ]; then
    mv "$backup/azops" "$install_dir" || warn "the previous version is in $backup/azops; move it back to $install_dir"
  fi
  rm -rf "$tmp"
  [ -z "$stage" ] || rm -rf "$stage"
  [ -z "$backup" ] || [ -e "$backup/azops" ] || rm -rf "$backup"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Find a gzip that can test a file. Having the command isn't enough: some builds of gzip can't test. So each
# candidate must accept an empty gzip file and refuse the same file with one bit of its checksum changed.
printf '\037\213\010\000\000\000\000\000\000\003\003\000\000\000\000\000\000\000\000\000' > "$tmp/sound.gz"
printf '\037\213\010\000\000\000\000\000\000\003\003\000\001\000\000\000\000\000\000\000' > "$tmp/damaged.gz"
gzip_test=''
for tool in gzip gunzip; do
  if "$tool" -t "$tmp/sound.gz" >/dev/null 2>&1 && ! "$tool" -t "$tmp/damaged.gz" >/dev/null 2>&1; then
    gzip_test="$tool"
    break
  fi
done
[ -n "$gzip_test" ] || die 1 "gzip is required to check the download, and no gzip or gunzip here can test a file. Install gzip and run the installer again."

say "Downloading $asset ($tag)"
download "$url" "$tmp/$asset" "$asset"
download "$url.sha256" "$tmp/$asset.sha256" "$asset.sha256"
expected="$(awk 'NR == 1 {print tolower($1)}' "$tmp/$asset.sha256")"
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' || die 5 "$asset.sha256 doesn't contain a SHA256 hash; not installing"
actual="$(sha256_of "$tmp/$asset" | tr '[:upper:]' '[:lower:]')"
[ "$expected" = "$actual" ] || die 5 "SHA256 mismatch for $asset: expected $expected, got $actual. Not installing."
say "Verified SHA256 $actual"

# The archive may hold only regular files and folders. A link, or a marker of its own, could make the
# installer write outside the install folder, so check the listing before extracting and the result after.
# Some tar programs don't compare what they unpack with the checksum at the end of the gzip file, so a damaged
# archive would install. gzip -t compares them.
"$gzip_test" -t "$tmp/$asset" 2>/dev/null || die 1 "couldn't extract $asset"
listing="$(tar -tvzf "$tmp/$asset" 2>/dev/null)" || die 1 "couldn't extract $asset"
if printf '%s\n' "$listing" | grep -Eqv '^[-d]'; then
  die 1 "$asset has an entry that isn't a regular file or folder; not installing"
fi
stage="$(mktemp -d "$parent/.azops-stage.XXXXXX")"
tar -xzf "$tmp/$asset" -C "$stage" 2>/dev/null || die 1 "couldn't extract $asset"
if [ -n "$(find "$stage" ! -type f ! -type d 2>/dev/null | head -n 1)" ]; then
  die 1 "$asset has an entry that isn't a regular file or folder; not installing"
fi
[ ! -e "$stage/$marker" ] || die 1 "$asset has an unexpected entry: $marker; not installing"
[ -f "$stage/azops" ] || die 1 "$asset doesn't contain azops"
chmod 755 "$stage/azops"
# The version comes from the archive's VERSION file, or from the tag when that file is missing or its
# first line is blank. It goes into the marker, so it must be a version the marker check accepts.
new_version=''
[ ! -f "$stage/VERSION" ] || new_version="$(sed -n -e '1s/^[[:space:]]*//' -e '1s/[[:space:]]*$//' -e '1p' "$stage/VERSION")"
[ -n "$new_version" ] || new_version="$tag"
valid_version "$new_version" || die 1 "$asset has a VERSION file that isn't a version; not installing"
printf 'version=%s\nrid=%s\nsource=%s\n' "$new_version" "$rid" "$url" > "$stage/$marker"

old_version=''
! is_owned || old_version="$(sed -n 's/^version=//p' "$install_dir/$marker")"
if [ -d "$install_dir" ]; then
  # Keep the previous version in a new folder of its own until the new one is in place.
  backup="$(mktemp -d "$parent/.azops-old.XXXXXX")"
  mv "$install_dir" "$backup/azops"
  mv "$stage" "$install_dir" || die 1 "couldn't replace $install_dir. Close any running azops and try again."
  rm -rf "$backup"
  backup=''
else
  mv "$stage" "$install_dir"
fi
stage=''

if [ -n "$old_version" ]; then
  say "Upgraded azops $old_version -> $new_version ($rid) in $install_dir"
else
  say "Installed azops $new_version ($rid) in $install_dir"
fi

# Link the command, but leave a file or a link to another azops alone.
linked=0
if [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ]; then
  linked=1
elif [ -L "$link" ]; then
  warn "$link already points to $(readlink "$link"), so it wasn't changed. Run $target directly or remove $link."
elif [ -e "$link" ]; then
  warn "$link exists and isn't a link, so it wasn't replaced. Run $target directly or remove $link."
else
  mkdir -p "$bin_dir"
  ln -s "$target" "$link"
  linked=1
fi

# Quote a value for sh ('...' with '\'' for each quote) or for fish ('...' with \\ and \').
sh_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
fish_quote() { printf "'%s'" "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e "s/'/\\\\'/g")"; }

if [ "$linked" = 1 ]; then
  case ":$PATH:" in
    *":$bin_dir:"*)
      found="$(command -v azops 2>/dev/null || true)"
      if [ -n "$found" ] && [ "$found" != "$link" ]; then
        warn "another azops comes first on PATH: $found"
      fi
      ;;
    *)
      # Startup files belong to the user, so print the line for their shell instead of editing them.
      case "${SHELL:-}" in
        */zsh) profile="$HOME/.zshrc" ;;
        */bash) if [ "$os" = osx ]; then profile="$HOME/.bash_profile"; else profile="$HOME/.bashrc"; fi ;;
        */fish) profile="$HOME/.config/fish/config.fish" ;;
        *) profile="$HOME/.profile" ;;
      esac
      say "$bin_dir isn't on PATH. To use azops in new terminals, add this line to $profile:"
      case "$profile" in
        *.fish) say "  fish_add_path --path $(fish_quote "$bin_dir")" ;;
        *) say "  export PATH=$(sh_quote "$bin_dir"):\"\$PATH\"" ;;
      esac
      say "Then open a new terminal."
      ;;
  esac
fi

plugin_ok=0
if [ "$with_plugin" = 1 ]; then
  if command -v copilot >/dev/null 2>&1; then
    if copilot plugin list 2>/dev/null | grep -q 'azure-sre@pichuang'; then
      copilot plugin update azure-sre@pichuang && plugin_ok=1
    else
      if ! copilot plugin marketplace list 2>/dev/null | grep -q 'pichuang/azure-sre-skills'; then
        copilot plugin marketplace add pichuang/azure-sre-skills || warn "couldn't add the plugin marketplace"
      fi
      copilot plugin install azure-sre@pichuang && plugin_ok=1
    fi
    [ "$plugin_ok" = 1 ] || warn "the plugin step failed; run the plugin commands below yourself"
  else
    warn "GitHub Copilot CLI (copilot) isn't on PATH, so the plugin wasn't installed"
  fi
fi

say ""
say "Next steps:"
say "  az login --tenant '<tenant-id>'"
say "  azops whoami --subscription '<subscription-id>'"
if [ "$plugin_ok" = 0 ]; then
  say "Install the skills for GitHub Copilot CLI:"
  say "  copilot plugin marketplace add pichuang/azure-sre-skills"
  say "  copilot plugin install azure-sre@pichuang"
fi

}

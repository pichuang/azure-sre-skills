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
# 5 checksum. The copy in an azure-sre-offline-<rid> package installs from that package instead: 4 then means
# an incomplete package, and it can exit 1 after installing azops if the plugin isn't installed.
# This is the one POSIX sh script in the repo because a new macOS or Linux machine has no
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
# online downloads a release. The packager changes this one line to offline in the copy that goes into an
# azure-sre-offline-<rid> package: that copy installs from the payload folder next to it and never downloads.
mode=online
marker=.azops-install
offline_exe=.github/plugins/azure-sre/tools/azops/out/azops

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Installs the azops release for this OS and CPU, or upgrades it if it's already installed.
The installer in an azure-sre-offline-<rid> package installs from that package and never downloads.
It can exit 1 after installing azops if the plugin isn't installed.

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
# Without the slashes at the end: a link named with one would be read as the folder it points to.
while :; do
  case "$install_dir" in ?*/) install_dir="${install_dir%/}" ;; *) break ;; esac
done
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

# Quote a value for sh ('...' with '\'' for each quote) or for fish ('...' with \\ and \').
sh_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
fish_quote() { printf "'%s'" "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e "s/'/\\\\'/g")"; }
have() { command -v "$1" >/dev/null 2>&1; }

physical_path() (
  if [ -d "$1" ]; then
    CDPATH='' cd -P "$1" && pwd -P
  else
    base="$(basename "$1")"
    resolved="$(physical_path "$(dirname "$1")")" || exit 1
    case "$base" in
      .) printf '%s\n' "$resolved" ;;
      ..) dirname "$resolved" ;;
      *) printf '%s/%s\n' "${resolved%/}" "$base" ;;
    esac
  fi
)

was_offline() {
  is_owned && grep -q '^source=offline:' "$install_dir/$marker"
}

owns_link() {
  [ -L "$link" ] || return 1
  linked_target="$(readlink "$link")"
  case "$linked_target" in "$install_dir/azops"|"$install_dir/$offline_exe") return 0 ;; esac
  # Older online installs may have linked through an alias of the install folder.
  case "$linked_target" in "$original_dir/azops"|"$original_dir/$offline_exe") return 0 ;; esac
  case "$linked_target" in
    /*/azops)
      # The executable in one layout may already be gone after switching to the other.
      linked_target="$(physical_path "$linked_target")" || return 1
      linked_dir="$(physical_path "$install_dir")" || return 1
      case "$linked_target" in "$linked_dir/azops"|"$linked_dir/$offline_exe") return 0 ;; esac
      ;;
  esac
  return 1
}

copilot_call() {
  if ! copilot_output="$(copilot "$@" 2>&1)"; then
    warn "copilot $* failed: $copilot_output"
    return 1
  fi
}

read_marketplace() {
  copilot_call plugin marketplace list || return 1
  marketplace="$(printf '%s\n' "$copilot_output" | sed -n 's/^[[:space:]]*• pichuang (\(.*\))$/\1/p')"
}

plugin_listed() {
  printf '%s\n' "$copilot_output" | grep -Eq "^[[:space:]]*• azure-sre@pichuang[[:space:]]$1"
}

remove_plugin_commands() {
  say "  copilot plugin uninstall azure-sre@pichuang"
  say "  copilot plugin marketplace remove pichuang"
}

# What to run when the registration of an offline install is left behind. --force is needed once the
# folder it points to is gone or replaced, because Copilot CLI can't read the marketplace there any more.
# It removes whatever marketplace has the name, so the user checks first that it is this install's.
force_remove_commands() {
  say "When copilot works, check where the pichuang marketplace comes from:"
  say "  copilot plugin marketplace list"
  say "Only if it shows pichuang (Local: $physical_dir), remove it and its plugin with:"
  say "  copilot plugin marketplace remove --force pichuang"
  say "If it shows another source or no pichuang marketplace, or you can't check, don't use --force."
}

# Remove the marketplace and plugin that the offline install in the folder registered. Afterwards
# registration is removed; partial when the removal started and didn't finish; left when it may all still be
# there because copilot is missing or failed; or empty when the pichuang marketplace isn't this install's.
# Returns 1 when copilot failed.
remove_local_plugin() {
  registration=left
  physical_dir="$(physical_path "$install_dir")" || physical_dir="$install_dir"
  if ! have copilot; then
    warn "GitHub Copilot CLI (copilot) isn't on PATH, so the local plugin registration couldn't be removed."
    return 0
  fi
  read_marketplace || return 1
  if [ "$marketplace" != "Local: $physical_dir" ]; then
    registration=''
    return 0
  fi
  copilot_call plugin list || return 1
  if plugin_listed ''; then
    registration=partial
    copilot_call plugin uninstall azure-sre@pichuang || return 1
    say "Removed the azure-sre plugin from GitHub Copilot CLI"
  fi
  registration=partial
  copilot_call plugin marketplace remove pichuang || return 1
  say "Removed the pichuang marketplace from GitHub Copilot CLI"
  registration=removed
}

original_dir="$install_dir"
registration=''
previous_offline=0
if [ "$action" = uninstall ]; then
  # An install folder that is itself a link isn't uninstalled: what it points to is someone else's to name.
  # A folder above it may be a link.
  if [ -L "$install_dir" ]; then
    die 1 "$install_dir is a link, so nothing was removed. Pass the folder it points to as --install-dir, or remove the link yourself."
  fi
  check_owned
  # Only an offline install registered a marketplace, so only then is Copilot CLI called. It needs the live
  # marketplace files to remove the registration, so this comes before the folder. A Copilot CLI that fails
  # doesn't keep azops installed: the folder is removed, and the run ends with 1 and the commands to finish.
  copilot_failed=0
  if was_offline; then
    remove_local_plugin || copilot_failed=1
  fi
  # Remove the link only when it points at this install.
  if owns_link; then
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
  case "$registration" in
    left|partial)
      warn "azops was removed, but its plugin registration in GitHub Copilot CLI wasn't."
      force_remove_commands
      exit "$copilot_failed" ;;
    removed) ;;
    *) say "To remove the plugin too, run: copilot plugin uninstall azure-sre@pichuang" ;;
  esac
  exit 0
fi

# The offline copy installs from the payload folder next to it. Without a script file, as when sh reads the
# script from a pipe, there is no package, and the run ends as for an incomplete one.
package_dir=''
payload=''
if [ "$mode" = offline ] && [ -f "$0" ]; then
  case "$0" in /*) script_path="$0" ;; *) script_path="$PWD/$0" ;; esac
  package_dir="$(CDPATH='' cd -P "$(dirname "$script_path")" && pwd -P)"
  payload="$package_dir/payload"
fi

case "$version" in
  latest) tag=latest ;;
  *)
    release_version "${version#v}" ||
      die 2 "invalid --version $version; use x.y.z or latest"
    tag="v${version#v}"
    ;;
esac

if [ "$mode" = online ]; then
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
fi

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
  if have sha256sum; then sha256sum < "$1" | awk '{print $1}'
  elif have shasum; then shasum -a 256 < "$1" | awk '{print $1}'
  elif have openssl; then openssl dgst -sha256 < "$1" | awk '{print $NF}'
  else die 1 "no SHA256 tool found: install sha256sum, shasum, or openssl"; fi
}

incomplete_package() {
  die 4 "the offline package next to this installer is incomplete. Download and extract azure-sre-offline-$rid again. Nothing was downloaded or installed."
}

bad_manifest() {
  die 5 "the offline payload doesn't match its MANIFEST.sha256 or contains an unsafe entry. Not installing. Extract the archive again into a new folder and run the installer from there."
}

package_line() {
  LC_ALL=C awk 'NR == 1 { sub(/\r$/, ""); value = $0 } END { if (NR != 1) exit 1; print value }' "$1"
}

check_payload_types() {
  unsafe="$(find "$1" ! -type d ! -type f -print)" || bad_manifest
  [ -z "$unsafe" ] || bad_manifest
}

payload_complete() {
  for required in VERSION RID MANIFEST.sha256 .github/plugin/marketplace.json .github/plugins/azure-sre/plugin.json "$offline_exe"; do
    [ -f "$1/$required" ] || return 1
  done
}

verify_payload() {
  # Compare both files and directories. Use find -exec so a line break in a filename can't
  # masquerade as two entries in the inventory.
  entries="$(cd "$stage" && find . ! -name . -exec sh -c '
    lf="
"
    cr="$(printf "\r")"
    for path do
      case "$path" in *"$lf"*|*"$cr"*) exit 1 ;; esac
      if [ -d "$path" ]; then kind=D; else kind=F; fi
      printf "%s %s\n" "$kind" "${path#./}"
    done
  ' sh {} +)" || bad_manifest
  listed="$(LC_ALL=C awk '
    BEGIN { print "F MANIFEST.sha256" }
    {
      hash = substr($0, 1, 64)
      path = substr($0, 67)
      if (length(hash) != 64 || hash ~ /[^0-9A-Fa-f]/ || substr($0, 65, 2) != "  " ||
          path == "" || path ~ /[\\\r]/ || path ~ /(^|\/)(\.|\.\.|\.azops-install)(\/|$)/ ||
          path ~ /^\// || path ~ /\/\// || path ~ /\/$/ || path == "MANIFEST.sha256" || files[path]++) exit 1
      print "F " path
      while (sub(/\/[^\/]+$/, "", path)) {
        if (dirs[path]++) break
        print "D " path
      }
    }
  ' "$stage/MANIFEST.sha256")" || bad_manifest
  [ "$(printf '%s\n' "$entries" | LC_ALL=C sort)" = "$(printf '%s\n' "$listed" | LC_ALL=C sort)" ] || bad_manifest
  while IFS= read -r entry; do
    expected="$(printf '%.64s' "$entry" | tr '[:upper:]' '[:lower:]')"
    actual="$(sha256_of "$stage/${entry#*  }")" || exit 1
    [ "$expected" = "$actual" ] || bad_manifest
  done < "$stage/MANIFEST.sha256"
  [ -z "$entry" ] || bad_manifest # read returns nonzero for a final line without LF.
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

if [ "$mode" = offline ]; then
  [ -n "$payload" ] || incomplete_package
  [ ! -L "$payload" ] || bad_manifest
  [ -d "$payload" ] || incomplete_package
  check_payload_types "$payload"
  payload_complete "$payload" || incomplete_package
  package_rid="$(package_line "$payload/RID")" || incomplete_package
  case "$package_rid" in osx-x64|osx-arm64|linux-x64|linux-arm64|win-x64|win-arm64) ;; *) incomplete_package ;; esac
  new_version="$(package_line "$payload/VERSION")" || incomplete_package
  release_version "$new_version" || incomplete_package
  [ "$package_rid" = "$rid" ] ||
    die 3 "this offline package is for $package_rid, but this machine is $rid. Download azure-sre-offline-$rid."
  [ "$tag" = latest ] || [ "$tag" = "v$new_version" ] ||
    die 2 "requested --version $version, but this offline package contains $new_version."
fi

check_owned
if was_offline; then previous_offline=1; fi
parent="$(dirname "$install_dir")"
if [ "$mode" = offline ]; then
  # Resolve aliases before creating anything; don't stage inside the extracted package or replace it.
  install_dir="$(physical_path "$install_dir")"
  case "$install_dir/" in "$package_dir/"*) die 1 "choose an install directory outside the extracted offline package." ;; esac
  case "$package_dir/" in "$install_dir/"*) die 1 "choose an install directory outside the extracted offline package." ;; esac
  check_owned
  parent="$(dirname "$install_dir")"
  target="$install_dir/$offline_exe"
fi
mkdir -p "$parent"
tmp=''
stage=''
backup=''
finished=0
link_failed=0

# Link the command, but leave a file or a link to another azops alone. Returns 1 when the link can't be written.
link_command() {
  linked=0
  if [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ]; then
    linked=1
  elif { [ "$mode" = offline ] || [ "$previous_offline" = 1 ]; } && owns_link; then
    ln -sfn "$target" "$link" || return 1
    linked=1
  elif [ -L "$link" ]; then
    warn "$link already points to $(readlink "$link"), so it wasn't changed. Run $target directly or remove $link."
  elif [ -e "$link" ]; then
    warn "$link exists and isn't a link, so it wasn't replaced. Run $target directly or remove $link."
  else
    mkdir -p "$bin_dir" || return 1
    ln -s "$target" "$link" || return 1
    linked=1
  fi
}

# On any exit, also after INT or TERM, leave the folder and the link for the same version, then remove the
# work folders. Once the new version is in the folder (its staging folder is gone), make its link; if the link
# can't be written, put the previous version back, which the link still points to. Before that, put the
# previous version back. A signal that arrives during this is ignored.
cleanup() {
  trap '' INT TERM
  if [ "$finished" = 0 ] && [ -n "$stage" ] && [ ! -e "$stage" ]; then
    if [ "$link_failed" = 0 ] && link_command; then
      warn "the installer stopped after it put azops $new_version in $install_dir. Run it again to finish."
    elif [ -z "$backup" ] || [ ! -d "$backup/azops" ]; then
      warn "azops $new_version is in $install_dir, but $link couldn't be written. Run $target directly, or run the installer again when $bin_dir can be written to."
    elif mv "$install_dir" "$backup/new" && mv "$backup/azops" "$install_dir"; then
      warn "$link couldn't be written, so the previous version was put back in $install_dir."
    else
      warn "$link couldn't be written, and the previous version couldn't be put back. It is in $backup/azops: to use it, put it in place of $install_dir. To use azops $new_version instead, remove $link and run the installer again."
      backup=''
    fi
  elif [ -n "$backup" ] && [ -d "$backup/azops" ] && [ ! -e "$install_dir" ]; then
    if ! mv "$backup/azops" "$install_dir"; then
      warn "the previous version is in $backup/azops; move it back to $install_dir"
      backup=''
    fi
  fi
  # The registration is removed before the folders are swapped, so an offline install that is still here,
  # or back, may be without it.
  if { [ "$registration" = partial ] || [ "$registration" = removed ]; } && was_offline; then
    say "The offline install is still in $install_dir, but its plugin registration in GitHub Copilot CLI may be gone. To register it again, run:"
    say "  copilot plugin marketplace add $(sh_quote "$install_dir")"
    say "  copilot plugin install azure-sre@pichuang"
    say "If copilot plugin marketplace list already shows pichuang (Local: $physical_dir), run only the second command."
  fi
  [ -z "$tmp" ] || rm -rf "$tmp"
  [ -z "$stage" ] || rm -rf "$stage"
  [ -z "$backup" ] || rm -rf "$backup" || warn "couldn't remove the previous version in $backup. Remove that folder yourself."
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "$mode" = offline ]; then
  stage="$(mktemp -d "$parent/.azops-stage.XXXXXX")"
  cp -pPR "$payload/." "$stage/" || die 1 "couldn't copy the offline payload to the staging directory."
  check_payload_types "$stage"
  if [ -e "$stage/$marker" ] || ! payload_complete "$stage"; then bad_manifest; fi
  verify_payload
  [ "$(package_line "$stage/RID")" = "$rid" ] && [ "$(package_line "$stage/VERSION")" = "$new_version" ] || bad_manifest
  say "Verified the offline payload (SHA256)"
  if [ "$(uname -s)" = Darwin ] && have xattr; then
    xattr -dr com.apple.quarantine "$stage" || die 1 "couldn't clear download marks from the offline payload."
  fi
  chmod 755 "$stage/$offline_exe"
  source="offline:$package_dir"
else
tmpdir="${TMPDIR:-/tmp}"
tmp="$(mktemp -d "${tmpdir%/}/azops-install.XXXXXX")"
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
source="$url"
fi
printf 'version=%s\nrid=%s\nsource=%s\n' "$new_version" "$rid" "$source" > "$stage/$marker"

old_version=''
! is_owned || old_version="$(sed -n 's/^version=//p' "$install_dir/$marker")"
# Copilot needs the old live marketplace files to uninstall the plugin and remove the marketplace.
if [ "$mode" = online ] && [ "$previous_offline" = 1 ]; then
  remove_local_plugin ||
    die 1 "couldn't remove the local plugin registration, so the offline install in $install_dir wasn't replaced. Fix copilot and run this again, or remove the offline install first with --uninstall."
fi
if [ -d "$install_dir" ]; then
  # Keep the previous version in a new folder of its own until the new one and its link are in place.
  backup="$(mktemp -d "$parent/.azops-old.XXXXXX")"
  { mv "$install_dir" "$backup/azops" && mv "$stage" "$install_dir"; } ||
    die 1 "couldn't replace $install_dir. Close any running azops and try again."
else
  mv "$stage" "$install_dir"
fi
if ! link_command; then
  link_failed=1
  die 1 "couldn't write $link."
fi
finished=1
if [ -n "$backup" ] && ! rm -rf "$backup"; then
  warn "couldn't remove the previous version in $backup. Remove that folder yourself."
  backup=''
fi

if [ -n "$old_version" ]; then
  say "Upgraded azops $old_version -> $new_version ($rid) in $install_dir"
else
  say "Installed azops $new_version ($rid) in $install_dir"
fi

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

next_steps() {
  say ""
  say "Next steps:"
  say "  az login --tenant '<tenant-id>'"
  say "  azops whoami --subscription '<subscription-id>'"
}

if [ "$mode" = offline ]; then
  retry="sh $(sh_quote "$package_dir/$(basename "$0")") --install-dir $(sh_quote "$install_dir")"
  plugin_status=1
  if ! have copilot; then
    plugin_status=0
    cli_check="NOT FOUND. azops is installed; the plugin isn't. This installer doesn't download it."
  else
    cli_check=found
    if read_marketplace; then
      if [ -n "$marketplace" ] && [ "$marketplace" != "Local: $install_dir" ]; then
        warn "azops $new_version is installed in $install_dir; the plugin was NOT installed from this package because a marketplace named pichuang is already registered from $marketplace."
        say "To use this package's plugin, run:"
        remove_plugin_commands
        say "  $retry"
        plugin_status=2
      elif { [ -n "$marketplace" ] || copilot_call plugin marketplace add "$install_dir"; } &&
        copilot_call plugin install azure-sre@pichuang && copilot_call plugin list &&
        plugin_listed '.*[[:space:]]\(enabled\)[[:space:]]*$'; then
        say "Installed the azure-sre plugin for GitHub Copilot CLI, loaded from $install_dir"
        plugin_status=0
      fi
    fi
    if [ "$plugin_status" = 1 ]; then
      warn "azops $new_version is installed in $install_dir; couldn't confirm that the azure-sre plugin was installed from this package. Run this installer again:"
      say "  $retry"
    fi
  fi
  say ""
  say "Checked what the skills need:"
  say "  GitHub Copilot CLI (copilot): $cli_check"
  if ! have copilot; then
    say "    After you install Copilot CLI, run this installer again, or run:"
    say "      copilot plugin marketplace add $(sh_quote "$install_dir")"
    say "      copilot plugin install azure-sre@pichuang"
  fi
  if have az; then
    say "  Azure CLI (az): found"
  else
    say "  Azure CLI (az): NOT FOUND. azops and the skills need Azure CLI to sign in. This installer doesn't download it."
  fi
  next_steps
  [ "$plugin_status" = 0 ] || exit 1
  exit 0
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

next_steps
if [ "$plugin_ok" = 0 ]; then
  say "Install the skills for GitHub Copilot CLI:"
  say "  copilot plugin marketplace add pichuang/azure-sre-skills"
  say "  copilot plugin install azure-sre@pichuang"
fi
if [ "$registration" = left ]; then
  warn "the plugin registration of the offline install that was replaced is still in GitHub Copilot CLI."
  force_remove_commands
fi

}

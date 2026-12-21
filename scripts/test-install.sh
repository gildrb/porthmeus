#!/bin/sh
# Exercise the installer against private release archives; never download or install system-wide.
set -eu

installer="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)/install.sh"
work="$(mktemp -d "${TMPDIR:-/tmp}/porthmeus-install-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT INT TERM
mkdir "$work/tools"

# The host platform remains fixed for every private archive in this run.
case "$(uname -s):$(uname -m)" in
  Linux:x86_64|Linux:amd64) platform=linux-x64 ;;
  Linux:aarch64|Linux:arm64) platform=linux-arm64 ;;
  Darwin:arm64|Darwin:aarch64) platform=darwin-arm64 ;;
  Darwin:x86_64) platform=darwin-x64 ;;
  *) printf 'unsupported installer test host\n' >&2; exit 1 ;;
esac

cat > "$work/tools/curl" <<'EOF'
#!/bin/sh
set -eu
output=''
url=''
previous=''
for argument in "$@"; do
  if [ "$previous" = '-o' ]; then
    output="$argument"
  fi
  case "$argument" in
    https://github.com/gildrb/porthmeus/releases/*) url="$argument" ;;
  esac
  previous="$argument"
done
case "$url" in
  */latest) printf '%s' "https://github.com/gildrb/porthmeus/releases/tag/porthmeus-v${FIXTURE_VERSION}" ;;
  */download/porthmeus-v"$FIXTURE_VERSION"/*) cp "$FIXTURE_DOWNLOADS/${url##*/}" "$output" ;;
  *) printf 'unexpected fixture download: %s\n' "$url" >&2; exit 1 ;;
esac
EOF
chmod 755 "$work/tools/curl"

case_dir=''
version=''
count=0

fail() {
  printf 'FAIL: %s: %s\n' "${case_dir##*/}" "$*" >&2
  if [ -f "$case_dir/output" ]; then cat "$case_dir/output" >&2; fi
  exit 1
}

make_binary() {
  name="$1"
  reported="$2"
  cat > "$case_dir/stage/$name" <<EOF
#!/bin/sh
if [ "\$#" -ne 1 ] || [ "\$1" != '--version' ]; then
  exit 2
fi
printf '%s\\n' '$reported'
EOF
  chmod 755 "$case_dir/stage/$name"
}

begin_case() {
  case_dir="$work/$1"
  version="$2"
  mkdir -p "$case_dir/stage" "$case_dir/downloads" "$case_dir/bin" \
    "$case_dir/tmp" "$case_dir/home"
  printf 'previous main\n' > "$case_dir/bin/porthmeus"
  printf 'previous publisher\n' > "$case_dir/bin/porthmeus-publisher"
  printf 'unrelated p command\n' > "$case_dir/bin/p"
  cp "$case_dir/bin/porthmeus" "$case_dir/previous-main"
  cp "$case_dir/bin/porthmeus-publisher" "$case_dir/previous-publisher"
  cp "$case_dir/bin/p" "$case_dir/previous-p"
  make_binary porthmeus "$version"
}

package_case() {
  archive="porthmeus-${version}-${platform}.tar.gz"
  tar -czf "$case_dir/downloads/$archive" -C "$case_dir/stage" .
  if command -v sha256sum >/dev/null 2>&1; then
    digest="$(sha256sum "$case_dir/downloads/$archive" | awk '{print $1}')"
  else
    digest="$(shasum -a 256 "$case_dir/downloads/$archive" | awk '{print $1}')"
  fi
  printf '%s  %s\n' "$digest" "$archive" > "$case_dir/downloads/SHA256SUMS"
}

run_install() {
  HOME="$case_dir/home" TMPDIR="$case_dir/tmp" \
    PATH="$work/tools:$PATH" FIXTURE_VERSION="$version" \
    FIXTURE_DOWNLOADS="$case_dir/downloads" PORTHMEUS_INSTALL_BIN_DIR="$case_dir/bin" \
    sh "$installer" "$@" > "$case_dir/output" 2>&1
}

assert_p_unchanged() {
  if [ -L "$case_dir/previous-p" ]; then
    [ -L "$case_dir/bin/p" ] || fail 'replaced an unrelated p symlink'
    [ "$(readlink "$case_dir/bin/p")" = "$(readlink "$case_dir/previous-p")" ] \
      || fail 'retargeted an unrelated p symlink'
  else
    [ ! -L "$case_dir/bin/p" ] || fail 'replaced an unrelated p command with a symlink'
    cmp -s "$case_dir/previous-p" "$case_dir/bin/p" || fail 'overwrote an unrelated p command'
  fi
}

pass() {
  count=$((count + 1))
  printf 'ok: %s\n' "${case_dir##*/}"
}

expect_failure() {
  if run_install "$@"; then fail 'accepted an incomplete or invalid archive'; fi
  cmp -s "$case_dir/previous-main" "$case_dir/bin/porthmeus" \
    || fail 'changed the installed main binary before validation completed'
  cmp -s "$case_dir/previous-publisher" "$case_dir/bin/porthmeus-publisher" \
    || fail 'changed the installed publisher before validation completed'
  assert_p_unchanged
  pass
}

expect_success() {
  publisher_expected="$1"
  shift
  run_install "$@" || fail 'rejected a valid archive'
  cmp -s "$case_dir/stage/porthmeus" "$case_dir/bin/porthmeus" \
    || fail 'did not install the validated main binary'
  [ "$("$case_dir/bin/porthmeus" --version)" = "$version" ] || fail 'installed wrong main version'
  if [ "$publisher_expected" = yes ]; then
    cmp -s "$case_dir/stage/porthmeus-publisher" "$case_dir/bin/porthmeus-publisher" \
      || fail 'did not install the validated publisher'
    [ "$("$case_dir/bin/porthmeus-publisher" --version)" = "$version" ] \
      || fail 'installed wrong publisher version'
  else
    cmp -s "$case_dir/previous-publisher" "$case_dir/bin/porthmeus-publisher" \
      || fail 'changed the publisher during a historical install'
  fi
  assert_p_unchanged
  pass
}

for historical in 0.4.0 0.4.2 0.4.3 0.5.0; do
  begin_case "historical-$historical" "$historical"
  package_case
  expect_success no "$historical"
done

for required in 0.4.1 0.4.4 0.5.1 0.6.0 0.6.1 99.0.0; do
  begin_case "missing-publisher-$required" "$required"
  package_case
  expect_failure "$required"
done

begin_case latest-missing-publisher 0.6.1
package_case
expect_failure

begin_case valid-current-pair 0.6.1
make_binary porthmeus-publisher "$version"
package_case
expect_success yes "$version"

begin_case unrelated-p-symlink 0.6.1
make_binary porthmeus-publisher "$version"
rm "$case_dir/bin/p" "$case_dir/previous-p"
ln -s another-tool "$case_dir/bin/p"
ln -s another-tool "$case_dir/previous-p"
package_case
expect_success yes "$version"

for component in porthmeus porthmeus-publisher; do
  begin_case "wrong-version-$component" 0.6.1
  make_binary porthmeus-publisher "$version"
  make_binary "$component" 99.0.0
  package_case
  expect_failure "$version"

  begin_case "symlink-$component" 0.6.1
  make_binary porthmeus-publisher "$version"
  mv "$case_dir/stage/$component" "$case_dir/stage/actual-binary"
  ln -s actual-binary "$case_dir/stage/$component"
  package_case
  expect_failure "$version"

  for permissions in 4755 2755; do
    begin_case "set-id-$component-$permissions" 0.6.1
    make_binary porthmeus-publisher "$version"
    chmod "$permissions" "$case_dir/stage/$component"
    package_case
    expect_failure "$version"
  done
done

printf '%s installer regression cases passed\n' "$count"

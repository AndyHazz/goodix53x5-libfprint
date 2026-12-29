#!/usr/bin/env bash
# Build libfprint with this driver from inside the driver repository.

set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work_dir="${GOODIX_LOCAL_BUILD_DIR:-$repo_dir/.build}"
libfprint_dir="$work_dir/libfprint"
libfprint_ref="${GOODIX_LIBFPRINT_REF:-v1.94.100}"
build_dir="${GOODIX_MESON_BUILDDIR:-builddir}"
meson_options=(
  --prefix=/usr
  -Ddrivers=goodix53x5
  -Dudev_hwdb=disabled
  -Dudev_rules=disabled
  -Dintrospection=false
  -Dinstalled-tests=false
  -Ddoc=false
)

mkdir -p "$work_dir"

if [ ! -d "$libfprint_dir/.git" ]; then
  git clone https://gitlab.freedesktop.org/libfprint/libfprint.git "$libfprint_dir"
fi

git -C "$libfprint_dir" fetch --tags --quiet
# For a branch, build what upstream has now rather than the local copy of it.
if git -C "$libfprint_dir" rev-parse --quiet --verify "origin/$libfprint_ref^{commit}" >/dev/null; then
  libfprint_ref="origin/$libfprint_ref"
fi
git -C "$libfprint_dir" reset --hard --quiet
git -C "$libfprint_dir" checkout --quiet "$libfprint_ref"
git -C "$libfprint_dir" reset --hard --quiet "$libfprint_ref"

"$repo_dir/install.sh" "$libfprint_dir"

if [ -d "$libfprint_dir/$build_dir" ]; then
  meson setup "$libfprint_dir/$build_dir" "$libfprint_dir" --reconfigure "${meson_options[@]}"
else
  meson setup "$libfprint_dir/$build_dir" "$libfprint_dir" "${meson_options[@]}"
fi

ninja -C "$libfprint_dir/$build_dir" "$@"

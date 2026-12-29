#!/usr/bin/env bash
# Build libfprint with this driver and run it against a software sensor.
# Needs no hardware. Uses the same tree and environment overrides as
# build-local.sh. Set GOODIX_SKIP_BUILD=1 to reuse an existing build.

set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work_dir="${GOODIX_LOCAL_BUILD_DIR:-$repo_dir/.build}"
src="$work_dir/libfprint"
build="$src/${GOODIX_MESON_BUILDDIR:-builddir}"
out_dir="$work_dir/tests"
mkdir -p "$out_dir"

if [ -z "${GOODIX_SKIP_BUILD:-}" ]; then
  "$repo_dir/scripts/build-local.sh" libfprint/libfprint-2.so.2.0.0
fi

# OpenCV 5 renamed the features2d module to features.
if pkg-config --exists opencv5; then
  features=-lopencv_features
else
  features=-lopencv_features2d
fi

lib="$build/libfprint"
gcc -std=gnu99 -Wall -g -rdynamic ${GOODIX_TEST_CFLAGS:-} \
  -DG_LOG_DOMAIN='"libfprint-goodix53x5-test"' \
  -I"$src/libfprint" -I"$lib" -I"$src/libfprint/drivers/goodix53x5" \
  -I"$src/libfprint/nbis/include" -I"$src/libfprint/nbis/libfprint-include" \
  $(pkg-config --cflags gusb gio-unix-2.0) \
  "$repo_dir/tests/test_goodix53x5_emulated.c" \
  -Wl,--start-group "$lib/libfprint-drivers.a" "$lib/libfprint-private.a" \
  "$lib/libnbis.a" "$lib/libsigfm.a" -Wl,--end-group \
  "$lib/libfprint-2.so.2.0.0" -Wl,-rpath,"$lib" \
  $(pkg-config --libs gusb gio-unix-2.0 gmodule-2.0) -lcrypto \
  -lopencv_core -lopencv_imgproc -lopencv_flann "$features" -lstdc++ -lm \
  -o "$out_dir/test_goodix53x5_emulated"

exec "$out_dir/test_goodix53x5_emulated" "$@"

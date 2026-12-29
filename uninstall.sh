#!/bin/bash
# Remove the Goodix 53x5 driver files from a libfprint source tree.
#
# Usage: ./uninstall.sh [--dry-run] /path/to/libfprint
#
# This removes the files copied by install.sh and reverses its Meson patch. If
# the patch does not reverse cleanly, it prints the manual steps instead.

set -euo pipefail

usage() {
    echo "Usage: $0 [--dry-run] /path/to/libfprint"
}

DRY_RUN=0
LIBFPRINT_DIR=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        -n|--dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "Error: unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
        *)
            if [ -n "$LIBFPRINT_DIR" ]; then
                echo "Error: expected exactly one libfprint path." >&2
                usage >&2
                exit 1
            fi
            LIBFPRINT_DIR="$1"
            shift
            ;;
    esac
done

if [ "$#" -gt 0 ]; then
    if [ -n "$LIBFPRINT_DIR" ] || [ "$#" -ne 1 ]; then
        echo "Error: expected exactly one libfprint path." >&2
        usage >&2
        exit 1
    fi
    LIBFPRINT_DIR="$1"
fi

if [ -z "$LIBFPRINT_DIR" ]; then
    usage >&2
    exit 1
fi

if [ ! -f "$LIBFPRINT_DIR/meson.build" ] || [ ! -f "$LIBFPRINT_DIR/libfprint/meson.build" ]; then
    echo "Error: $LIBFPRINT_DIR does not look like a libfprint source tree." >&2
    exit 1
fi

remove_dir() {
    local label="$1"
    local path="$2"

    if [ ! -d "$path" ]; then
        echo "Not found, skipping $label: $path"
        return
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        echo "Would remove $label: $path"
        return
    fi

    rm -rf -- "$path"
    echo "Removed $label: $path"
}

echo "Uninstalling Goodix 53x5 driver files from $LIBFPRINT_DIR ..."

remove_dir "driver sources" "$LIBFPRINT_DIR/libfprint/drivers/goodix53x5"
remove_dir "SIGFM library" "$LIBFPRINT_DIR/libfprint/sigfm"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if grep -q "^drivers_info = {" "$LIBFPRINT_DIR/meson.build"; then
    PATCH_FILE="$SCRIPT_DIR/meson-integration-1.94.100.patch"
else
    PATCH_FILE="$SCRIPT_DIR/meson-integration.patch"
fi

if ! grep -q "'goodix53x5'" "$LIBFPRINT_DIR/meson.build" "$LIBFPRINT_DIR/libfprint/meson.build"; then
    echo "The driver is not registered in the Meson files."
elif patch -R -f --dry-run -d "$LIBFPRINT_DIR" -p1 < "$PATCH_FILE" >/dev/null; then
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "Would reverse $(basename "$PATCH_FILE")"
    else
        patch -R -f -d "$LIBFPRINT_DIR" -p1 < "$PATCH_FILE"
    fi
else
    cat <<EOF

Could not reverse $(basename "$PATCH_FILE"). Manual cleanup required:

1. In $LIBFPRINT_DIR/libfprint/meson.build:
   - Remove the 'goodix53x5' entry from the driver_sources dictionary.
   - Remove the SIGFM/OpenCV block, from opencv_pc to libsigfm.
   - Remove libsigfm from the link_with lists and opencv_dep from dependencies.

2. In $LIBFPRINT_DIR/meson.build, remove the 'goodix53x5' entries.

3. Restore data/autosuspend.hwdb and libfprint/fprint-list-udev-hwdb.c:
     git checkout data/autosuspend.hwdb libfprint/fprint-list-udev-hwdb.c
EOF
fi

cat <<EOF

This only cleans the source tree. To put the system library back, reinstall your
distribution's libfprint package and restart fprintd, for example:

  sudo apt install --reinstall libfprint-2-2     # Debian, Ubuntu
  sudo dnf reinstall libfprint                   # Fedora
  sudo systemctl restart fprintd

To build libfprint from this tree without the driver, use a new build directory:
the old one still has -Ddrivers=goodix53x5 set.
EOF

if [ "$DRY_RUN" -eq 1 ]; then
    echo ""
    echo "Dry run complete. No files were changed."
else
    echo ""
    echo "Done."
fi

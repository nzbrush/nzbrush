#!/bin/sh
set -eu

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

resolve_data_dir() {
    data_dir="${NZBRUSH_DATA_DIR:-/data}"
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --)
                break
                ;;
            --data-dir|-d)
                if [ "$#" -ge 2 ] && [ -n "$2" ]; then
                    data_dir="$2"
                    shift 2
                    continue
                fi
                ;;
            --data-dir=*)
                val="${1#--data-dir=}"
                if [ -n "$val" ]; then
                    data_dir="$val"
                fi
                ;;
            -d=*)
                val="${1#-d=}"
                if [ -n "$val" ]; then
                    data_dir="$val"
                fi
                ;;
        esac
        shift
    done
    printf '%s' "$data_dir"
}

owner_uid() {
    stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1" 2>/dev/null || echo ""
}

chown_if_root_owned() {
    target="$1"
    uid="$2"
    gid="$3"
    if [ -e "$target" ] && [ -w "$target" ] && [ "$(owner_uid "$target")" = "0" ]; then
        chown "$uid:$gid" "$target" 2>/dev/null || true
    fi
}

UMASK_VAL="${UMASK:-0022}"
case "$UMASK_VAL" in
    [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7])
        umask "$UMASK_VAL"
        ;;
    *)
        echo "nzbrush-entrypoint: invalid UMASK '$UMASK_VAL' (expected 3-4 octal digits, e.g. 0022)" >&2
        exit 1
        ;;
esac

PUID_VAL="${PUID:-}"
PGID_VAL="${PGID:-}"

if [ -n "$PUID_VAL" ] && ! is_uint "$PUID_VAL"; then
    echo "nzbrush-entrypoint: invalid PUID '$PUID_VAL' (expected non-negative integer)" >&2
    exit 1
fi

if [ -n "$PGID_VAL" ] && ! is_uint "$PGID_VAL"; then
    echo "nzbrush-entrypoint: invalid PGID '$PGID_VAL' (expected non-negative integer)" >&2
    exit 1
fi

if [ "$(id -u)" = "0" ] && { [ -n "$PUID_VAL" ] || [ -n "$PGID_VAL" ]; }; then
    TARGET_UID="${PUID_VAL:-${PGID_VAL:-0}}"
    TARGET_GID="${PGID_VAL:-${PUID_VAL:-0}}"

    DATA_DIR="$(resolve_data_dir "$@")"
    if [ ! -d "$DATA_DIR" ]; then
        mkdir -p "$DATA_DIR"
    fi

    # Adjust ownership on the data root and top-level metadata/default directories only
    # when owned by root, avoiding blind recursive chown across large or read-only mounts
    # and preserving existing non-root host bind mount ownership.
    chown_if_root_owned "$DATA_DIR" "$TARGET_UID" "$TARGET_GID"
    chown_if_root_owned "$DATA_DIR/nzbrush.toml" "$TARGET_UID" "$TARGET_GID"
    if [ -d "$DATA_DIR/admin" ] && [ -w "$DATA_DIR/admin" ]; then
        find "$DATA_DIR/admin" -user 0 -exec chown "$TARGET_UID:$TARGET_GID" {} + 2>/dev/null || true
    fi
    for subdir in incomplete complete nzb_backup watch scripts; do
        chown_if_root_owned "$DATA_DIR/$subdir" "$TARGET_UID" "$TARGET_GID"
    done

    if [ "$TARGET_UID" != "0" ] || [ "$TARGET_GID" != "0" ]; then
        if ! setpriv --reuid="$TARGET_UID" --regid="$TARGET_GID" --clear-groups \
            sh -c 'test -r "$1" && test -w "$1"' _ "$DATA_DIR"; then
            echo "nzbrush-entrypoint: data directory '$DATA_DIR' is not readable/writable by PUID=$TARGET_UID PGID=$TARGET_GID (existing non-root ownership was preserved; adjust PUID/PGID or host mount permissions)" >&2
            exit 1
        fi
        exec setpriv --reuid="$TARGET_UID" --regid="$TARGET_GID" --clear-groups /usr/local/bin/nzbrush "$@"
    fi
fi

exec /usr/local/bin/nzbrush "$@"

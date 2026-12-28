#!/usr/bin/env bash
# Source from the project root. Keep Bash 3.2 compatibility for macOS.
verify_libraries() {
    local digest path actual entry
    local -a checksum
    if command -v sha256sum >/dev/null; then
        checksum=(sha256sum)
    else
        checksum=(shasum -a 256)
    fi
    if [[ ! -d lib || -L lib ]]; then
        echo "Expected a local lib directory" >&2
        return 1
    fi
    PINNED_JARS=()
    while read -r digest path || [[ -n "$digest" ]]; do
        if [[ ! "$digest" =~ ^[0-9a-f]{64}$ || ! "$path" =~ ^lib/[a-zA-Z0-9._+-]+\.jar$ ||
              ! -f "$path" || -L "$path" ]]; then
            echo "Invalid or missing pinned library: $path" >&2
            return 1
        fi
        for entry in ${PINNED_JARS[@]+"${PINNED_JARS[@]}"}; do
            if [[ "$entry" == "$path" ]]; then
                echo "Duplicate library pin: $path" >&2
                return 1
            fi
        done
        actual=$("${checksum[@]}" < "$path") || return 1
        if [[ "${actual%% *}" != "$digest" ]]; then
            echo "Library digest mismatch: $path" >&2
            return 1
        fi
        PINNED_JARS+=("$path")
    done < v1/lib-pins.sha256
    if [[ ${#PINNED_JARS[@]} -eq 0 ]]; then
        echo "Empty library pin list" >&2
        return 1
    fi
    (
        shopt -s nullglob dotglob
        entries=(lib/*)
        if [[ ${#entries[@]} -ne ${#PINNED_JARS[@]} ]]; then
            echo "Unexpected contents in lib/" >&2
            exit 1
        fi
    ) || return 1
}
verify_libraries || exit 1

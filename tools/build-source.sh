#!/usr/bin/env bash
# Package a Git tree, without history, local files or generated build directories.
# Maven sources stay outside lib/ so the desktop build never loads them.
set -euo pipefail
cd "$(dirname "$0")/.."
tree=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{tree}")
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
git show "$tree:v1/source-pins.sha256" > "$scratch/pins"
git show "$tree:v1/lib-pins.sha256" > "$scratch/binaries"
# Refuse a tree containing unreviewed runtime binaries.
git ls-tree -r --name-only "$tree" -- lib/ | LC_ALL=C sort > "$scratch/list"
awk '{print $2}' "$scratch/binaries" | LC_ALL=C sort > "$scratch/expected"
diff -u "$scratch/expected" "$scratch/list"
extra=()
while read -r digest path; do
    [[ "$digest" =~ ^[0-9a-f]{64}$ && "$path" =~ ^lib/([a-z0-9-]+)-([0-9.]+)\.jar$ ]] || exit 1
    artifact=${BASH_REMATCH[1]}
    version=${BASH_REMATCH[2]}
    case "$artifact" in
        bc*-jdk18on) group=org/bouncycastle ;;
        dec) group=org/brotli ;;
        *) echo "Review source location for $artifact" >&2; exit 1 ;;
    esac
    git show "$tree:$path" | sha256sum -c <(echo "$digest  -") >/dev/null
    name="$artifact-$version-sources.jar"
    grep -Fqx "$name" <(awk '{print $2}' "$scratch/pins") || {
        echo "Missing source pin for $name" >&2
        exit 1
    }
    curl --proto '=https' --fail --silent --show-error --retry 2 \
        "https://repo.maven.apache.org/maven2/$group/$artifact/$version/$name" -o "$scratch/$name"
    extra+=("--add-file=$scratch/$name")
done < "$scratch/binaries"
(cd "$scratch" && sha256sum --strict -c pins)
mkdir -p dist
out="dist/axiom-source-$tree.tar.gz"
git archive --format=tar.gz --prefix=axiom/third-party-sources/ "${extra[@]}" \
    --prefix=axiom/ -o "$scratch/source.tar.gz" "$tree"
mv "$scratch/source.tar.gz" "$out"
sha256sum "$out"

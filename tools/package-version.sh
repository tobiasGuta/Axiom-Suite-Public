# Shared by release.sh and the native packagers. Keep the complete tag inside
# the JAR. The platform launchers require a numeric version.
export OPENSUITE_BUILD="${OPENSUITE_BUILD:-$(date -u +%Y%m%d-%H%M%S)}"
if [[ "$OPENSUITE_BUILD" =~ ^([0-9]{4})([0-9]{4})-([0-9]{6})$ ]]; then
    PACKAGE_VERSION="${BASH_REMATCH[1]}.$((10#${BASH_REMATCH[2]})).$((10#${BASH_REMATCH[3]}))"
elif [[ "$OPENSUITE_BUILD" =~ ^v([1-9][0-9]{0,3}\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3}))(-beta\.[1-9][0-9]*)?$ ]]; then
    PACKAGE_VERSION="${BASH_REMATCH[1]}"
else
    echo 'Expected a UTC timestamp (YYYYMMDD-HHMMSS), vX.Y.Z or vX.Y.Z-beta.N' >&2
    exit 1
fi
RELEASE_JAR="dist/opensuite_${OPENSUITE_BUILD}.jar"

#!/usr/bin/env bash
# Run after unpacking libraries so their META-INF entries cannot replace ours.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/META-INF
cp LICENSE CREDITS.md CONTRIBUTORS.md CHANGES.md THIRD-PARTY-NOTICES.md build/META-INF/

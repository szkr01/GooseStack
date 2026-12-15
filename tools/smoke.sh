#!/usr/bin/env bash
# Install and exercise the Linux extension in isolated Ghidra settings.
set -euo pipefail

if [[ -z "${GHIDRA_INSTALL_DIR:-}" ]]; then
    echo 'Set GHIDRA_INSTALL_DIR to Ghidra 12.1.4 PUBLIC.' >&2
    exit 1
fi
ghidra=$(realpath -- "$GHIDRA_INSTALL_DIR")
input=$(realpath -- "${1:-/usr/bin/wc}")
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$root"

gradle "-PGHIDRA_INSTALL_DIR=$ghidra" buildExtension
archive=
for candidate in dist/ghidra_12.1.4_PUBLIC_*_GooseStack.zip; do
    if [[ -f "$candidate" && ( -z "$archive" || "$candidate" -nt "$archive" ) ]]; then
        archive=$candidate
    fi
done
if [[ -z "$archive" ]]; then
    echo 'Expected a Ghidra 12.1.4 extension archive.' >&2
    exit 1
fi

run=$(mktemp -d "$root/build/smoke-XXXXXXXX")
settings="$run/settings"
app="$(id -un)-ghidra"
if [[ "$settings" == "${HOME%/}/"* ]]; then
    app=ghidra
fi
extensions="$settings/$app/ghidra_12.1.4_PUBLIC/Extensions"
mkdir -p -- "$extensions"
unzip -q "$archive" -d "$extensions"
if [[ ! -x "$extensions/GooseStack/os/linux_x86_64/goosestack" ]]; then
    echo 'The ZIP does not contain an executable Linux engine.' >&2
    exit 1
fi

log="$run/headless.log"
if ! GHIDRA_JAVA_OPTIONS= GHIDRA_HEADLESS_JAVA_OPTIONS= JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Dapplication.settingsdir=\"$settings\"" \
    "$ghidra/support/analyzeHeadless" "$run" check -import "$input" \
    -scriptPath "$root/src/test/scripts" -preScript UseGooseStack.java \
    -postScript VerifyGooseStack.java -deleteProject >"$log" 2>&1 ||
    ! grep -q 'PASS auto analysis' "$log" ||
    grep -q 'Native batch failed' "$log"; then
    printf 'Headless integration failed. See %s\n' "$log" >&2
    exit 1
fi
grep -E 'Enabled GooseStack|PASS auto analysis' "$log"

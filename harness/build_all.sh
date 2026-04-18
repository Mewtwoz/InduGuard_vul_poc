#!/usr/bin/env bash
# Compile all PoC C samples to x86-64 ELF binaries (stripped, -O2)
# Reproduces the compilation conditions described in the manuscript (§5.1).
#
# Requirements: gcc (x86-64), or set CC= to a cross-compiler
# Usage:  bash harness/build_all.sh [--arm]
#
# Outputs: harness/compiled/<CVE-ID>_vulnerable  (stripped binary)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
OUT_DIR="$SCRIPT_DIR/compiled"
mkdir -p "$OUT_DIR"

CC="${CC:-gcc}"
CFLAGS="-O2 -Wall -Wno-unused-variable -Wno-unused-parameter"
LDFLAGS="-lm"

if [[ "${1:-}" == "--arm" ]]; then
    CC="${ARM_CC:-arm-linux-gnueabi-gcc}"
    CFLAGS="$CFLAGS -march=armv7-a -mthumb"
fi

CATEGORIES=(category_PF category_AE category_SA category_APT)
PASS=0; FAIL=0

for cat in "${CATEGORIES[@]}"; do
    for cve_dir in "$ROOT/$cat"/CVE-*/; do
        cve_id="$(basename "$cve_dir")"
        src="$cve_dir/vulnerable.c"
        out="$OUT_DIR/${cve_id}_vulnerable"

        if [[ ! -f "$src" ]]; then
            echo "  [SKIP]  $cve_id — no vulnerable.c"
            continue
        fi

        if $CC $CFLAGS -o "$out" "$src" $LDFLAGS 2>/dev/null; then
            strip "$out" 2>/dev/null || true
            echo "  [OK]    $cve_id → $(basename "$out")"
            PASS=$((PASS + 1))
        else
            # Try without -lm for files that don't need it
            if $CC $CFLAGS -o "$out" "$src" 2>/dev/null; then
                strip "$out" 2>/dev/null || true
                echo "  [OK]    $cve_id → $(basename "$out")"
                PASS=$((PASS + 1))
            else
                echo "  [FAIL]  $cve_id — compilation failed"
                FAIL=$((FAIL + 1))
            fi
        fi
    done
done

echo ""
echo "Build complete: $PASS compiled, $FAIL failed"
echo "Binaries in: $OUT_DIR/"

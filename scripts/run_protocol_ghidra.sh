#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 /path/to/libdevice.so /path/to/libsyrp-protocol.so" >&2
  exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"
libdevice="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
protocol="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
project_dir="$repo_root/analysis/local"
output_dir="${OPENGENIE_OUTPUT_DIR:-$repo_root/analysis/generated}"
run_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
log_prefix="$output_dir/protocol-ghidra-$run_stamp"
ghidra_headless="${GHIDRA_HEADLESS:-/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless}"

if [[ -z "${JAVA_HOME:-}" ]] && command -v brew >/dev/null 2>&1; then
  for formula in openjdk@25 openjdk; do
    prefix="$(brew --prefix "$formula" 2>/dev/null || true)"
    if [[ -x "$prefix/libexec/openjdk.jdk/Contents/Home/bin/java" ]]; then
      export JAVA_HOME="$prefix/libexec/openjdk.jdk/Contents/Home"
      break
    fi
  done
fi
if [[ -n "${JAVA_HOME:-}" ]]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
if ! command -v java >/dev/null 2>&1; then echo "Set JAVA_HOME to a Ghidra-compatible JDK." >&2; exit 2; fi
if [[ ! -x "$ghidra_headless" ]]; then echo "Ghidra headless executable not found: $ghidra_headless" >&2; exit 2; fi
if [[ ! -r "$libdevice" || ! -r "$protocol" ]]; then echo "Both input libraries must be readable." >&2; exit 2; fi

mkdir -p "$project_dir" "$output_dir"
export OPENGENIE_OUTPUT_DIR="$output_dir"
"$ghidra_headless" "$project_dir" "OpenGenieProtocol" \
  -import "$libdevice" -import "$protocol" -overwrite \
  -scriptPath "$script_dir/ghidra" \
  -postScript AuditNativeProtocol.java \
  -log "$log_prefix.log" -scriptlog "$log_prefix-scripts.log" \
  2>&1 | tee "$log_prefix-console.log"

if rg -n 'SCRIPT ERROR|error: cannot find symbol|The class could not be found|Script not found|UnsupportedClassVersionError' \
  "$log_prefix.log" "$log_prefix-scripts.log" "$log_prefix-console.log"; then
  echo "At least one Ghidra script failed; inspect the logs above." >&2
  exit 1
fi

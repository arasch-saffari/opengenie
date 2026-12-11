#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 /path/to/libdevice.so /path/to/libsyrp-protocol.so" >&2
  exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/ghidra_run_common.sh"
libdevice="$(input_file "$1")"
protocol="$(input_file "$2")"
if [[ ${libdevice##*/} == "${protocol##*/}" ]]; then
  echo "The two inputs must have distinct filenames for the Ghidra exports." >&2
  exit 2
fi

prepare_ghidra_run protocol OpenGenieProtocol
run_headless -import "$libdevice" -import "$protocol" -postScript AuditNativeProtocol.java
publish_ghidra_run protocol unused "$libdevice" "$protocol"

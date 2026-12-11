#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 /path/to/firmware.bin 0x08008000 [project-name]" >&2
  exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"
image="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
base="$2"
project_name="${3:-OpenGenieV1}"
project_dir="$repo_root/analysis/local"
output_dir="${OPENGENIE_OUTPUT_DIR:-$repo_root/analysis/generated}"
run_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
log_prefix="$output_dir/ghidra-${project_name}-${run_stamp}"
ghidra_headless="${GHIDRA_HEADLESS:-/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless}"

if [[ -z "${JAVA_HOME:-}" ]]; then
  if command -v brew >/dev/null 2>&1; then
    for formula in openjdk@25 openjdk; do
      prefix="$(brew --prefix "$formula" 2>/dev/null || true)"
      if [[ -x "$prefix/libexec/openjdk.jdk/Contents/Home/bin/java" ]]; then
        export JAVA_HOME="$prefix/libexec/openjdk.jdk/Contents/Home"
        break
      fi
    done
  fi
fi
if [[ -n "${JAVA_HOME:-}" ]]; then
  export PATH="$JAVA_HOME/bin:$PATH"
fi
if ! command -v java >/dev/null 2>&1; then
  echo "A Ghidra-compatible Java runtime is required; set JAVA_HOME." >&2
  exit 2
fi
if [[ ! -x "$ghidra_headless" ]]; then
  echo "Ghidra headless executable not found: $ghidra_headless (set GHIDRA_HEADLESS)." >&2
  exit 2
fi
if [[ ! -r "$image" ]]; then
  echo "Firmware image is not readable: $image" >&2
  exit 2
fi

mkdir -p "$project_dir" "$output_dir"
export OPENGENIE_OUTPUT_DIR="$output_dir"
"$ghidra_headless" "$project_dir" "$project_name" \
  -import "$image" -loader BinaryLoader -loader-baseAddr "$base" \
  -processor ARM:LE:32:Cortex -overwrite \
  -scriptPath "$script_dir/ghidra" \
  -preScript SetThumbMode.java \
  -postScript AuditBootAndVectors.java \
  -postScript ClassifyVectorTable.java \
  -postScript ClassifyTbhDispatchTable.java \
  -postScript ClassifyLocaleAndPow10.java \
  -postScript ClassifyNewlibNumericData.java \
  -postScript ClassifyNewlibSpecialStrings.java \
  -postScript ClassifyCalendarTables.java \
  -postScript ClassifyDataInitializer.java \
  -postScript ClassifyFaultLiteralPool.java \
  -postScript ClassifyFaultRegisterFormatStrings.java \
  -postScript ClassifyFaultLabelLiteralPools.java \
  -postScript ClassifyReferencedLiteralPoolBatch.java \
  -postScript SeedVtableFunctionCandidate.java \
  -postScript SeedVerifiedGapFunctions.java \
  -postScript ClassifyReferencedNullReturnCallbacks.java \
  -postScript SeedCallbackIteratorCandidate.java \
  -postScript ClassifyIdentifierDispatchData.java \
  -postScript ClassifyDateStatusDispatch.java \
  -postScript SeedInitializedCallbackCandidate.java \
  -postScript SeedSecondInitializedCallback.java \
  -postScript ClassifyBuildMetadataStrings.java \
  -postScript ClassifyDecimalMultipliers.java \
  -postScript ClassifyCameraInterfaceStrings.java \
  -postScript ClassifyNibbleLookup.java \
  -postScript ClassifyReferencedFmodString.java \
  -postScript ClassifySignedZeroConstants.java \
  -postScript ClassifyOrphanSignAdjustBlock.java \
  -postScript ClassifyOrphanSharedEntryPreamble.java \
  -postScript ClassifyReferencedTestLabel.java \
  -postScript ClassifyReferencedLiteralBatch.java \
  -postScript ClassifyNumericFormatDescriptor.java \
  -postScript ClassifyCrosscheckedLiteralPool.java \
  -postScript ClassifyBatteryVtable.java \
  -postScript ClassifyCallbackIteratorThunk.java \
  -postScript ClassifyReferencedEtLabel.java \
  -postScript ClassifyReferencedCameraModeLabels.java \
  -postScript ClassifyReferencedVersionLabels.java \
  -postScript ClassifyMenuSettingsVtable.java \
  -postScript ClassifySettingsControllerVtable.java \
  -postScript ClassifyAdditionalMenuVtables.java \
  -postScript ClassifyPeripheralObjectVtable.java \
  -postScript ClassifyCallbackInitLiteralPool.java \
  -postScript ClassifyOrphanSignBitEntry.java \
  -postScript ClassifyOrphanMathTailBlocks.java \
  -postScript ClassifyOrphanReturnIsland.java \
  -postScript ClassifyFormatLiteralPool.java \
  -postScript ClassifyObjectFunctionPointers.java \
  -postScript ClassifyFormatModifierTable.java \
  -postScript ClassifyReferencedBlankLabel.java \
  -postScript AuditCoverage.java \
  -postScript ExportFirmwareMap.java \
  -postScript InspectGenie.java \
  -postScript ExtractPinout.java \
  -postScript AuditKnownGpioCallers.java \
  -postScript AuditSelectedSubsystems.java \
  -postScript DecompileSubsystems.java \
  -postScript DecompileRemaining.java \
  -postScript AnalyzeDisplayAndKeys.java \
  -postScript AnalyzeMotorAndTimers.java \
  -postScript AnalyzeUiAndBrickRisks.java \
  -postScript AuditSelectedHardwarePaths.java \
  -postScript AuditCoverage.java \
  -log "$log_prefix.log" \
  -scriptlog "$log_prefix-scripts.log" \
  2>&1 | tee "$log_prefix-console.log"

if rg -n 'SCRIPT ERROR|error: cannot find symbol|The class could not be found|Script not found|UnsupportedClassVersionError' \
  "$log_prefix.log" "$log_prefix-scripts.log" "$log_prefix-console.log"; then
  echo "At least one Ghidra script failed; inspect the logs above." >&2
  exit 1
fi

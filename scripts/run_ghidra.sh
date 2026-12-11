#!/usr/bin/env bash
set -euo pipefail

mode=firmware
if [[ ${1:-} == --listing-only ]]; then
  mode=listing
  shift
fi
if [[ $# -lt 2 || $# -gt 3 || ! $2 =~ ^0[xX][[:xdigit:]]{1,8}$ ]]; then
  echo "Usage: $0 [--listing-only] /path/to/firmware.bin 0x08008000 [project-name]" >&2
  exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/ghidra_run_common.sh"
image="$(input_file "$1")"
base="$2"
project_name="${3:-OpenGenieV1}"

if [[ $mode == firmware ]]; then
  if ! python3 - "$image" "$base" <<'PY_CHECK'
import hashlib
import pathlib
import sys

image, base = sys.argv[1:]
known = "44633beddd4052cc2c8371424a485c3014df77911cc5300c1c98204e170db11d"
sys.exit(int(base, 0) != 0x08008000 or hashlib.sha256(pathlib.Path(image).read_bytes()).hexdigest() != known)
PY_CHECK
  then
    echo "The evidence classifiers require the recorded v2.8.4 image at 0x08008000. Use --listing-only for other inputs or bases." >&2
    exit 2
  fi
fi

post_scripts=()
if [[ $mode == firmware ]]; then
  post_scripts=(
    -postScript AuditBootAndVectors.java
    -postScript ClassifyVectorTable.java
    -postScript ClassifyTbhDispatchTable.java
    -postScript ClassifyLocaleAndPow10.java
    -postScript ClassifyNewlibNumericData.java
    -postScript ClassifyNewlibSpecialStrings.java
    -postScript ClassifyCalendarTables.java
    -postScript ClassifyDataInitializer.java
    -postScript ClassifyFaultLiteralPool.java
    -postScript ClassifyFaultRegisterFormatStrings.java
    -postScript ClassifyFaultLabelLiteralPools.java
    -postScript ClassifyReferencedLiteralPoolBatch.java
    -postScript SeedVtableFunctionCandidate.java
    -postScript SeedVerifiedGapFunctions.java
    -postScript ClassifyReferencedNullReturnCallbacks.java
    -postScript SeedCallbackIteratorCandidate.java
    -postScript ClassifyIdentifierDispatchData.java
    -postScript ClassifyDateStatusDispatch.java
    -postScript SeedInitializedCallbackCandidate.java
    -postScript SeedSecondInitializedCallback.java
    -postScript ClassifyBuildMetadataStrings.java
    -postScript ClassifyDecimalMultipliers.java
    -postScript ClassifyCameraInterfaceStrings.java
    -postScript ClassifyNibbleLookup.java
    -postScript ClassifyReferencedFmodString.java
    -postScript ClassifySignedZeroConstants.java
    -postScript ClassifyOrphanSignAdjustBlock.java
    -postScript ClassifyOrphanSharedEntryPreamble.java
    -postScript ClassifyReferencedTestLabel.java
    -postScript ClassifyReferencedLiteralBatch.java
    -postScript ClassifyNumericFormatDescriptor.java
    -postScript ClassifyCrosscheckedLiteralPool.java
    -postScript ClassifyBatteryVtable.java
    -postScript ClassifyCallbackIteratorThunk.java
    -postScript ClassifyReferencedEtLabel.java
    -postScript ClassifyReferencedCameraModeLabels.java
    -postScript ClassifyReferencedVersionLabels.java
    -postScript ClassifyMenuSettingsVtable.java
    -postScript ClassifySettingsControllerVtable.java
    -postScript ClassifyAdditionalMenuVtables.java
    -postScript ClassifyPeripheralObjectVtable.java
    -postScript ClassifyCallbackInitLiteralPool.java
    -postScript ClassifyOrphanSignBitEntry.java
    -postScript ClassifyOrphanMathTailBlocks.java
    -postScript ClassifyOrphanReturnIsland.java
    -postScript ClassifyFormatLiteralPool.java
    -postScript ClassifyObjectFunctionPointers.java
    -postScript ClassifyFormatModifierTable.java
    -postScript ClassifyReferencedBlankLabel.java
    -postScript ExportFirmwareMap.java
    -postScript InspectGenie.java
    -postScript ExtractPinout.java
    -postScript AuditKnownGpioCallers.java
    -postScript AuditSelectedSubsystems.java
    -postScript DecompileSubsystems.java
    -postScript DecompileRemaining.java
    -postScript AnalyzeDisplayAndKeys.java
    -postScript AnalyzeMotorAndTimers.java
    -postScript AnalyzeUiAndBrickRisks.java
    -postScript AuditSelectedHardwarePaths.java
  )
fi

prepare_ghidra_run "$mode" "$project_name"
run_headless -import "$image" -loader BinaryLoader -loader-baseAddr "$base" \
  -processor ARM:LE:32:Cortex -preScript SetThumbMode.java \
  ${post_scripts[@]+"${post_scripts[@]}"} -postScript AuditCoverage.java
publish_ghidra_run "$mode" "$base" "$image"

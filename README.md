# OpenGenie

OpenGenie is a reverse-engineering project for the Syrp Genie v1. The goal is to understand the factory firmware and device interfaces well enough to build replacement firmware and a companion app.

> The work is in the research stage. Static evidence now strongly supports image base `0x08008000`; the updater destination and actual board map, hardware behavior, and protocol compatibility remain unverified. Read the [analysis status](docs/analysis_status.md), [address-base comparison](docs/base_address_comparison.md), [evidence rules](docs/analysis_method.md) and [open gaps](docs/open_gaps.md) before relying on a finding.

**Flash status: blocked.** The USB recovery path has not been demonstrated, the bootloader is not included in the supplied image, and no SWD recovery setup is available. See the [recovery gate](docs/recovery_gate.md); do not flash custom firmware while it is closed.

## Repository layout

- `docs/` — findings, evidence status, safety notes and unresolved questions.
- `scripts/` — portable raw-image scanners and Ghidra scripts.
- `analysis/generated/` — local, reproducible output; intentionally ignored by Git.
- `analysis/local/` — optional Ghidra project and scratch data; intentionally ignored.
- `firmware/` — future replacement firmware.
- `app/` — future companion app.
- `re/` — local reverse-engineering scratch space; ignored and never required to build the public source tree.

## Inputs and privacy

The original Syrp firmware and Manfrotto Motion app packages are proprietary research inputs. They are not distributed in this repository. Do not commit firmware `.bin` files, APK/XAPK packages, extracted app contents, Ghidra databases, or raw device dumps. Place a legally obtained firmware image in a private local path and pass it explicitly to analysis scripts.

## Quick start

Raw-image inventory (Python 3, no third-party packages):

```sh
python3 scripts/analyze_vectors.py /path/to/Genie_v2.8.4.bin --base 0x08008000
python3 scripts/scan_raw_candidates.py /path/to/Genie_v2.8.4.bin --base 0x08008000
```

`0x08008000` is the best-supported static mapping, not proof of the updater target or physical flash map. The vector scan reports candidate entries and does not establish that the image starts there. See [analysis method](docs/analysis_method.md).

For Ghidra setup and the analysis scripts, see [`scripts/README.md`](scripts/README.md).

The current [analysis status](docs/analysis_status.md) reports 98.82% byte/listing coverage at base `0x08008000`; this is not semantic completeness, and 2,522 bytes remain unclassified across 886 ranges. The [verified static data layout](docs/data_layout.md) documents the reset-time RAM initializer, validated switch, locale, calendar and numeric tables, fault-handler literal pool, parser/status callbacks, initialized callback roots, build strings, and remaining gaps. The [app protocol catalog](docs/protocol_catalog.md) lists app-side symbol candidates and explicitly separates them from Genie v1 support.

## Current status

At base `0x08008000`, the reset vector resolves to startup code at file offset `0x19b54`, and the startup sequence initializes `.data`/`.bss` before application initialization. The physical updater placement, exact MCU/SRAM map, and runtime launch path still require confirmation before implementation.

## License

No project license has been selected yet. Until one is added, public visibility does not grant permission to reuse the source.

# OpenGenie

OpenGenie is a reverse-engineering project for the Syrp Genie v1. The goal is to understand the factory firmware and device interfaces well enough to build replacement firmware and a companion app.

> The work is in the research stage. Several hardware, boot, memory-map and protocol claims remain unverified. Read the [analysis status](docs/analysis_status.md), [evidence rules](docs/analysis_method.md) and [open gaps](docs/open_gaps.md) before relying on a finding.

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
python3 scripts/analyze_vectors.py /path/to/Genie_v2.8.4.bin --base 0x08020000
python3 scripts/scan_raw_candidates.py /path/to/Genie_v2.8.4.bin --base 0x08020000
```

`0x08020000` is the current working hypothesis for the image base, not proof of the active boot path. The vector scan reports candidate entries and does not establish that the image starts there. See [analysis method](docs/analysis_method.md).

For Ghidra setup and the analysis scripts, see [`scripts/README.md`](scripts/README.md).

## Current status

The firmware image has not yet been shown to contain a conventional, valid reset vector at the assumed base. The word interpreted as the initial stack pointer is `0x20000400`; the word interpreted as the reset vector targets code at `0x08021b54` that currently disassembles as a small helper, not an evident startup routine. Resolving the boot path and SRAM map is a prerequisite for implementation.

## License

No project license has been selected yet. Until one is added, public visibility does not grant permission to reuse the source.

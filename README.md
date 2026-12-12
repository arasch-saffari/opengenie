# OpenGenie

**Open-source firmware for the original Syrp Genie**

An independent project for the G01 camera motion controller.

[Firmware source](firmware/core) · [Run the tests](#try-it-on-your-computer) · [Stock firmware reference](#stock-firmware-reference) · [Roadmap](#roadmap) · [Contribute](CONTRIBUTING.md)

The original Syrp Genie moves a camera through pans and linear slides for time-lapse and video. OpenGenie is an effort to keep that hardware useful and repairable. We're documenting how the factory firmware works and building a replacement that owners can inspect, build, and improve.

The target is the original **Genie v1 (G01 / SY0030-0001)**. Genie One and Genie Mini are separate devices. The Mini is of interest as a potential wired Sync peer.

> **Development status:** The firmware source is available now and runs in offline tests. A stock USB update succeeded on a G01. Recovery when the application cannot start still needs verification, so there is no flashable OpenGenie release yet. See the [recovery gate](docs/recovery_gate.md).

## What works today

| Area | Current status |
| --- | --- |
| Firmware | A portable C11 core models ramp selection, timer calculations, complete wired Sync frames, and navigation between Genie settings and About. It builds on a computer and as freestanding Cortex-M3 object files. |
| Stock behavior | Python reference tests exercise the motion arithmetic and Sync fields. The [research notes](docs/README.md) record the underlying observations and what still needs hardware evidence. |
| Device identification | The original G01 has been updated successfully with stock v2.8.4. The [MCU evidence](docs/mcu_candidates.md) favors the STM32F2 family. The installed part and board revision are still open. |

## Roadmap

1. **Build out the offline firmware.** Test button events, menu navigation, settings, and display updates with simulated inputs.
2. **Verify the hardware and recovery path.** Identify the G01 board and MCU, confirm the flash layout and bootloader handoff, and establish recovery from an application that fails to start.
3. **Bring up the device.** Validate peripheral behavior, motor outputs, and feedback against measurements on the identified board before releasing a build for it.
4. **Test wired Sync and explore a companion app.** Capture traffic with a compatible peer and document the operations supported by the original Genie.

See the [detailed task list](TODO.md) and [open technical questions](docs/open_gaps.md).

## Try it on your computer

Clone this repository or use **Code → Download ZIP**. You'll need Python 3 and a C compiler.

```sh
python3 -m unittest discover -s firmware/offline -v
```

The tests compile the C core, compare motion and Sync with the Python reference model, and check the About screen with simulated inputs. See the [firmware build notes](firmware/README.md) for the ARM compile check.

## Stock firmware reference

The reverse-engineering reference is **Syrp Genie v2.8.4** for the original G01. The Wayback Machine captured the original Syrp support attachment on February 10, 2023. [Download `Genie_v2.8.4.bin` from the archived Syrp support site](https://web.archive.org/web/20230210192642if_/https://support.syrp.co.nz/hc/en-us/article_attachments/360001887335/Genie_v2.8.4.bin)

The file is **213,624 bytes**. From the directory containing the download, verify it against the reference SHA-256.

```sh
printf '%s  %s\n' \
  '44633beddd4052cc2c8371424a485c3014df77911cc5300c1c98204e170db11d' \
  'Genie_v2.8.4.bin' | shasum -a 256 -c -
```

Pass the verified local file to the [analysis scripts](scripts/README.md). The [Ghidra reference run](docs/analysis_status.md#reference-run-at-0x08008000-2026-12-11) lists the tools, static base, and commands. The offline firmware tests use synthetic fixtures and run without the download. Factory firmware binaries and Android APKs stay outside the repository.

## Help build OpenGenie

Contributions are welcome. A clear photo of an already-open G01's PCB, a copy of public board documentation, a test fixture, or a small documentation correction can move the project forward. You can also help with the offline firmware using only a computer.

Start with the [contribution guide](CONTRIBUTING.md), browse the [open issues](https://github.com/arasch-saffari/opengenie/issues), or open a pull request.

## License

OpenGenie's original source code and documentation are available under the [MIT License](LICENSE).

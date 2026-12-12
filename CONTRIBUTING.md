# Contributing to OpenGenie

OpenGenie welcomes hardware observations, documentation fixes, test cases, and code. Start with the [roadmap](README.md#roadmap) and [open technical questions](docs/open_gaps.md), or open an issue to describe what you found.

## Help with an original Genie

- **Board identification.** If you already have an opened G01, a clear photo of the MCU marking and board revision can help resolve [HW-01](TODO.md#hardware--braucht-gerät-oder-messdaten). Include the model and stock firmware version if you know them. Remove any serial numbers from public photos.
- **Stock behavior.** Report the firmware version, the steps you took, and what you observed. For a Sync observation, include the peer model and how the devices were connected.
- **Documentation.** Link to an existing public source and explain what it establishes. If the evidence comes from static analysis, include the image version, file offset or address, and tool version.

The [recovery gate](docs/recovery_gate.md) applies to any custom firmware flashing. Share only material you have permission to publish. Keep stock firmware, APKs, raw device dumps, and private captures out of issues and pull requests.

## Help with software

1. Fork the repository and make a focused change.
2. Run the relevant checks from the repository root.

   ```sh
   python3 -m unittest discover -s firmware/offline -v
   python3 -m unittest discover -s scripts/tests -v
   ```

3. Open a pull request and describe what changed, the tests you ran, and any behavior that still needs a device measurement.

See the [project guide](AGENTS.md) for repository conventions and the [analysis method](docs/analysis_method.md) for recording evidence.

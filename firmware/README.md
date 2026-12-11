# Firmware implementation

## Offline stock model

Run the checks from the repository root with Python 3 and the standard library.

```sh
python3 -m unittest discover -s firmware/offline -v
```

- [Motion model](offline/motion.py) selects both traced ramp field groups from a caller-supplied 76-byte block. It also calculates the timer state for the common `0x0800dae8` / `0x0800dd80` update path, including the latter's optional RAM override. Inputs are firmware words and a register snapshot. The model performs no register I/O. See [field offsets](../docs/eeprom_analysis.md#field-inventory-for-logical-block-0x0180) and [timer observations](../docs/hardware.md#4-motor-control-code-observations).
- [Sync model](offline/sync.py) packs and verifies one complete local USART2 frame, then models the battery and firmware-text stores for selectors `0x0002` and `0x0024`. Its frame envelope is 1–46 body bytes, and it checks that each field fits before using it. Those model boundaries are explicit because the stock ISR's timing, stale-buffer behavior and other selectors are outside the model. See [the frame evidence](../docs/protocol_catalog.md#usart2-receive-loop-and-local-framing).

The checks use synthetic EEPROM and frame fixtures and verify values at the timer scaling boundary. Physical timing, electrical states and peer interoperability require the HW-03 and HW-04 records listed in [the SOL-01 device questions](../docs/analysis_status.md#device-dependent-questions-from-sol-01). Hardware-driving code and flashable firmware depend on the [recovery gate](../docs/recovery_gate.md) and the [project guide](../AGENTS.md).

# Firmware implementation

## Portable C core

[The C11 interface](core/opengenie.h) exposes ramp selection, timer snapshot arithmetic, and complete Sync frame encoding and handling. The implementation uses caller-owned buffers and fixed-width integer types. It runs without a board, heap, or device headers.

The [menu model](core/menu.c) tracks selection in Recording mode and Genie settings, routes activation and back events, and snapshots the two Mini Sync labels when About opens. Initialize a `struct genie_menu` to zero to start in Recording mode. Query `genie_menu_selection` for the active row and pass synthetic events to `genie_menu_handle_event`. See the [static evidence and scope](../docs/offline_menu.md).

Run the host checks with Python 3 and a C compiler (`cc`, or set `CC`).

```sh
python3 -m unittest discover -s firmware/offline -v
```

The tests compile a temporary native library and compare motion and Sync results with the Python reference model. They also exercise the Settings and About transitions and check how the display formats all 256 battery byte values.

For a freestanding ARM compile check from the repository root, use Clang with ARM target support.

```sh
(
  set -e
  genie_objects="$(mktemp -d)"
  for source in motion sync menu; do
    clang --target=arm-none-eabi -mcpu=cortex-m3 -mthumb -std=c11 -O2 \
      -ffreestanding -Wall -Wextra -Wconversion -Werror -pedantic \
      -c "firmware/core/$source.c" -o "$genie_objects/$source.o"
  done
  file "$genie_objects/"*.o
)
```

The Cortex-M3 compiler target checks a common instruction set. The build stops at relocatable objects. Board selection and the physical boot path remain open. Verified with Python 3.9.6, Apple Clang 21.0.0, and GNU Arm objdump 2.47.20260726.

## Offline stock model

Run the Python reference checks alone from the repository root with Python 3 and the standard library.

```sh
python3 -m unittest discover -s firmware/offline -p 'test_stock_model.py' -v
```

- [Motion model](offline/motion.py) selects both traced ramp field groups from a caller-supplied 76-byte block. It also calculates the timer state for the common `0x0800dae8` / `0x0800dd80` update path, including the latter's optional RAM override. Inputs are firmware words and a register snapshot. The model performs no register I/O. See [field offsets](../docs/eeprom_analysis.md#field-inventory-for-logical-block-0x0180) and [timer observations](../docs/hardware.md#4-motor-control-code-observations).
- [Sync model](offline/sync.py) packs and verifies one complete local USART2 frame, then models the battery and firmware-text stores for selectors `0x0002` and `0x0024`. Its frame envelope is 1–46 body bytes, and it checks that each field fits before using it. Those model boundaries are explicit because the stock ISR's timing, stale-buffer behavior and other selectors are outside the model. See [the frame evidence](../docs/protocol_catalog.md#usart2-receive-loop-and-local-framing).

The checks use synthetic EEPROM and frame fixtures and verify values at the timer scaling boundary. Physical timing, electrical states and peer interoperability require the HW-03 and HW-04 records listed in [the SOL-01 device questions](../docs/analysis_status.md#device-dependent-questions-from-sol-01). Hardware-driving code and flashable firmware depend on the [recovery gate](../docs/recovery_gate.md) and the [project guide](../AGENTS.md).

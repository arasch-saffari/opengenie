# Official app protocol: candidate catalog

## Evidence and limits

The source artifact is the Manfrotto Motion 3.1.10 XAPK. The extracted ARM64 `libdevice.so` and `libsyrp-protocol.so` are stripped ELF files, but their dynamic symbol tables preserve selected demangled C++ exports and template instantiations. `scripts/extract_protocol_candidates.py` scans `libdevice.so` with `nm -D -C`; the local CSV records the library SHA-256 and is intentionally gitignored.

The table below is an **app-side candidate inventory**. A template instantiation shows that app code contains a message ID and related candidate payload type. It does not show that the official Genie v1 firmware implements it, that a given device path uses it, or the exact payload layout.

## Candidate IDs and payload names

| ID | Candidate payload name(s) | Writer message-type values |
|---:|---|---|
| 0 | `protocol_version` | 0, 1 |
| 1 | `built_in_test` | 1, 2 |
| 2 | `firmware_version` | 0, 1 |
| 4 | `device_version` | 0, 1, 2 |
| 5 | `device_name` | 0, 1, 2 |
| 6 | `device_battery` | 1 |
| 8 | No payload name exported | 0, 1 |
| 9 | `device_axis_info` | 0, 1 |
| 10 | `device_axis_key_frames` | 0, 1, 2 |
| 12 | `recording_info` | 0, 1, 2 |
| 21 | `device_axis_reset_origin` | 1, 2 |
| 22 | `device_axis_move_at_speed` | 2 |
| 23 | `jump_to_frame` | 2 |
| 26 | `device_axis_move_to_value` | 2 |
| 27 | `device_axis_state` | 0, 1 |
| 28 | `start_preview` | 2 |
| 29 | `start_recording` | 2 |
| 30 | No payload name exported | 2 |
| 31 | `peers_info` | 0, 1, 2 |
| 32 | `gpio` | 1 |
| 33 | `usb_port_test` | 1 |
| 34 | No payload name exported | 2 |
| 35 | `device_axis_mode` | 2 |
| 36 | `joby_spin_change_orientation` | 3 |
| 37 | `camera_video_recording` | 2 |
| 38 | `camera_state` | 0, 1 |
| 39 | `led_state` | — |
| 40 | `button_state` | — |
| 42 | `recording_progress` | 1 |
| 43 | `device_property` | 0, 1, 2 |
| 44 | `device_axis_property` | 0, 1, 2 |
| 45 | No payload name exported | 2 |
| 46 | `production_test_mode` | — |
| 47 | `transformed_adc_value` | — |
| 256 | No payload name exported | 2 |
| 258 | No payload name exported | 2 |
| 259 | `esp32_syrp_device_type` | 2 |
| 288 | `esp32_firmware_update_request` | 2 |
| 289 | `esp32_firmware_update_reply` | — |
| 290 | `esp32_firmware_file_received` | — |
| 292 | `esp32_firmware_update_progress` | — |
| 294 | `esp32_request_flash_hash` | 2 |
| 295 | `esp32_send_flash_hash` | — |
| 299 | `esp32_update_esp32_request` | 2 |
| 300 | `esp32_update_esp32_reply` | — |
| 301 | `esp32_flash_verify_result` | 2 |
| 303 | `esp32_get_saved_sector_hash` | 0 |
| 304 | `esp32_get_saved_sector_hash_reply` | — |
| 305 | `esp32_enable_factory_only_functions` | 2 |
| 306 | `esp32_stay_in_factory_mode` | 2 |
| 320 | `esp32_wifi_access_point_start` | 2 |
| 321 | No payload name exported | 2 |
| 322 | `esp32_wifi_access_point_started` | — |
| 323 | `esp32_wifi_access_point_stopped` | — |
| 774 | `motor_boot` | 2 |
| 775 | `motor_control_raw_imu_data` | 2 |
| 776 | `motor_pid_values` | 2 |
| 779 | `motor_voltage` | 2 |
| 780 | `motor_mode_stabilisation` | 0, 2 |
| 781 | `motor_position_data` | — |

## Other exported protocol components

`libsyrp-protocol.so` exports names for `raw_message_reader`, `raw_message_writer`, `message_header`, `dispatcher`, `ble_message_splitter`, `ble_message_assembler`, BLE UUID helpers and stream send/receive adaptors. Ghidra decompilation confirms a **4-byte raw-message header reservation** (`raw_message_writer` resizes the vector to payload size plus four, and `payload_offset()` returns four); `raw_message_reader::is_valid()` checks that the message has more than three bytes, and its payload accessor begins at byte offset four.

### Header fields supported by native instruction evidence

The ARM64 implementations in `libdevice.so` resolve part of the header layout (symbol addresses below are ELF virtual addresses):

| Bytes | Evidence and interpretation | Confidence / remaining question |
|---|---|---|
| `0–1` | Writer instantiations store the compile-time message ID with a 16-bit store at the header base; reader validators load a 16-bit value at the base and compare it with the same ID. The ARM64 ELF is little-endian, so the ID is little-endian `uint16`. | High for the app's native framing; still cross-check against a packet capture. |
| `2` | The inspected writer initializes a zero-filled 4-byte header and does not assign a meaning to this byte in the constructor path examined. | Meaning unresolved; do not assume it is always reserved or zero for every writer path. |
| `3[1:0]` | `message_header::message_type()` loads byte 3 and masks with `0x03` (`0x416304–0x416350`). The setter reads byte 3, keeps its upper six bits with `AND 0xfc`, ORs in the enum value, then writes byte 3 (`0x3faaa8–0x3fac84`). | High: two low bits encode the type; upper six bits are preserved as opaque options. |

Reader template instantiations dispatch type values `0`, `1`, `2`, `3` to the corresponding read, notify, write, and error payload template slots. This identifies the code-level categories but does not independently establish public protocol naming or compatibility with Genie v1. A concrete validator for ID 22 checks total message length against `4 + sizeof(payload)` for types 0–2, uses a fixed total of 8 bytes for type 3, and rejects other types; its write payload accessor begins at byte 4. This is native app behavior, not a complete specification for all IDs.

The exported `core::size_of<T>()` helpers provide native C++ struct sizes: all **77 of 77** discovered symbols returned an immediate constant under the inspected ARM64 library. The local CSV is `analysis/generated/protocol_payload_sizes.csv`; regenerate it with `scripts/extract_protocol_payload_sizes.py`. These sizes constrain fixed-size validators, but they do not reveal member names, byte order, signedness, or variable-length serialization and must not be presented as complete wire payload specifications.

Reproduce the key instruction evidence with:

```sh
objdump -d --start-address=0x3faaa8 --stop-address=0x3faaf0 re/arm64_libs/lib/arm64-v8a/libdevice.so
objdump -d --start-address=0x3fac60 --stop-address=0x3facc0 re/arm64_libs/lib/arm64-v8a/libdevice.so
objdump -d --start-address=0x416304 --stop-address=0x416354 re/arm64_libs/lib/arm64-v8a/libdevice.so
```

The BLE chunker/assembler code contains candidate per-chunk sequence state and different first/subsequent chunk overhead handling, but decompiler output alone does not establish exact wire byte meanings or all malformed/reorder cases. Treat chunk framing and UUID values as unresolved pending instruction-level validation and captures.

The Java `DeviceType` enum includes distinct `SyrpGenie` and `SyrpGenieOne` values. Syrp's published Manfrotto Motion compatibility list includes Genie One and other models. The original Genie (SY0030-0001) is absent from that list. Manfrotto advertises Bluetooth app control on the Genie One product page. These sources narrow the project's compatibility target. The original Genie's radio hardware and any indirect app-driven behavior remain open. [Manfrotto Motion compatibility](https://apps.apple.com/us/app/manfrotto-motion/id1566807793) · [Original Genie](https://www.manfrotto.com/global-en/genie-sy0030-0001/) · [Genie One](https://www.manfrotto.com/global-en/genie-one-sy0060-0001/)

## Original Genie wired Sync

The original Genie's product page lists compatibility with the first-generation Genie Mini. Trace the stock firmware's wired transport first. Under static mapping `0x08008000`:

| Evidence | Interpretation |
| --- | --- |
| `0x08014374` passes pin index 3 and alternate function 7 to the GPIO AF helper. The block at `0x08014386`–`0x080143ae` passes `0x2580` to the serial initialization path. | The code configures `PA3`/AF7 and requests 9,600 baud for USART2. Physical routing to the accessory connector remains open. |
| Direct calls to `0x080143f0` at `0x080197ea`, `0x0801a232` and `0x0801aac0`. | Entry points for tracing the candidate bit-banged transport and its modes. |
| The battery label is loaded at `0x08014f4a`, after the code calls `FUN_0801f5a8` at `0x08014f2e`. The getter reads one byte from `0x2000a408`. The UI multiplies the byte by 10 and formats it with the literal `%3i%%` before using the battery label. | In `FUN_08020fe8`, the handler forms a 16-bit selector at `0x08021094–0x0802109e` as `buffer[5] + (buffer[6] << 8)` (loads at `+5`/`+6`, then `UXTH`). The selector value `0x0002` branches to `0x080213fc` from both `0x08021022` and `0x08021604`. That block loads the byte at `buffer+8` (`0x080213fc`) and calls `FUN_0801f5b4` (`0x080213fe`), which stores it at `0x2000a408`. This establishes the selector width and the store into the UI backing byte. The value convention at the accessory remains to be measured. |
| The firmware label is loaded at `0x08014f62`. Getter `FUN_0801f5c0` returns `0x20004820`. | Selector `0x0024` branches at `0x080210a4` to `0x080213e8`. The call at `0x080213ea` passes `buffer+7` to `FUN_0801f5c8`, which copies ten bytes to `0x20004820` with no terminator or field-specific length check in the copy. |

See the [SOL-01 cross-check](analysis_status.md#sol-01-static-cross-check) for the reference run and GNU verification.

Direct calls to bitbang candidate `FUN_080143f0` were checked in the same listing. At `0x080197ea`, caller `FUN_08019760` sets `r0=0x18`, `r1=0x33`, calls the routine, then sets `r0=0` and returns; the result is discarded. At `0x0801a232`, the enclosing routine beginning `0x0801a09c` sets the same arguments; its return value is not read before the branch at `0x0801a236`. At `0x0801aac0`, caller `FUN_0801a8c8` likewise sets `r0=0x18`, `r1=0x33`, then branches onward at `0x0801aac4` without consuming `r0`. These are direct argument and return-use observations; the semantic meaning of either argument and whether the transport is used for Genie wired Sync remain unverified.

### USART2 receive loop and local framing

**Confirmed by code flow.** Vector slot 54 (file offset `0xd8`, word `0x080216a1`) enters `0x080216a0`. Its literal at `0x08021740` (offset `0x19740`) is `0x40004400`. It reads the peripheral through `FUN_0800a708` (register offset `+4`) and stores a byte at `0x080216e6` into the buffer at `0x2000aa24`. The literals at `0x08021750`, `0x08021a00` and `0x080212f0` resolve to that same base. The ready flag that the ISR sets at `0x0802171a` is the flag that `FUN_080218dc` tests at `0x080218e2` (both literals point to `0x2000aa14`). `FUN_080202dc` polls it at `0x08020482` and calls `FUN_08020fe8` at `0x0802048e` on a nonzero result.

| Local buffer offset | Confirmed use |
| --- | --- |
| `0..1` | Sync bytes `55 aa`, checked at `0x080216ec–0x08021722`. |
| `2` | Low eight bits of the sum of bytes `3..3+length` inclusive, compared at `0x0802190c–0x08021910`. |
| `3` | Length of the following body. The ISR enters its completion branch when byte count exceeds `length+3` (`0x08021704–0x0802171a`). The stock builder at `0x08021778` uses lengths through `0x2e` and passes `length+4` bytes to `FUN_080144fc`. This is a conservative envelope for offline fixtures. It does not characterize all receiver states or malformed-frame behavior. |
| `4` | First body byte. The builder writes `0x02` here at `0x080217c6`. The receive-side meaning remains open. |
| `5..6` | Little-endian selector, assembled at `0x08020ff4–0x08020ffe` and again in dispatch. |
| `7..` | Selector-specific data. `0x0002` takes the byte at `+8`. `0x0024` takes ten bytes starting at `+7`. Field-specific validation is unestablished. |

The earlier assignment of firmware text to `0x0058` and the earlier buffer base `0x2000aa29` are superseded. `0x2000aa29` is the low selector byte at base plus five. `0x0058` branches at `0x080210ae` to `0x0802139c`, where control flow tests flags and loads signed halfwords. The table at `0x0802126c` is entered for selector `0x0009` via `0x0802120c` and has no target at the text copier.

**Hardware open (HW-04).** Capture raw traffic and correlate it with the display on an identified board and stock version. Record the cable and peer, levels, PA3/USART2 RX, candidate bitbang pins and timestamps. This should establish routing to the connector, the messages exchanged by a particular peer, and the role of the separate bitbang path. The native app protocol above remains a separate evidence source.

## Next analysis items

- Resolve byte 2 and the meaning of byte 3's upper six option bits; cross-check header interpretations against a raw packet capture.
- Trace device selection and model-specific feature gates from app UI/controller into `libdevice.so`.
- Map message IDs to concrete payload fields, widths, signedness, byte order, optionality and limits; record unknown fields explicitly.
- Capture traffic only if a real compatible device/transport is available; preserve raw captures and identify device/app versions.
- Trace read/write paths for the original Genie and compare with a stock Sync capture before attributing any app-side ID to it.

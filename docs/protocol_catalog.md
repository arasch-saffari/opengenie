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
| `3[1:0]` | `message_header::message_type()` loads byte 3 and masks with `0x03` (`0x416304–0x416350`). The setter reads byte 3, clears mask `0xfc`, ORs in the enum value, then writes byte 3 (`0x3faaa8–0x3fac84`). | High: two low bits encode the type; upper six bits are preserved as opaque options. |

Reader template instantiations dispatch type values `0`, `1`, `2`, `3` to the corresponding read, notify, write, and error payload template slots. This identifies the code-level categories but does not independently establish public protocol naming or compatibility with Genie v1. A concrete validator for ID 22 checks total message length against `4 + sizeof(payload)` for types 0–2, uses a fixed total of 8 bytes for type 3, and rejects other types; its write payload accessor begins at byte 4. This is native app behavior, not a complete specification for all IDs.

The exported `core::size_of<T>()` helpers provide native C++ struct sizes: all **77 of 77** discovered symbols returned an immediate constant under the inspected ARM64 library. The local CSV is `analysis/generated/protocol_payload_sizes.csv`; regenerate it with `scripts/extract_protocol_payload_sizes.py`. These sizes constrain fixed-size validators, but they do not reveal member names, byte order, signedness, or variable-length serialization and must not be presented as complete wire payload specifications.

Reproduce the key instruction evidence with:

```sh
objdump -d --start-address=0x3faaa8 --stop-address=0x3faaf0 re/arm64_libs/lib/arm64-v8a/libdevice.so
objdump -d --start-address=0x3fac60 --stop-address=0x3facc0 re/arm64_libs/lib/arm64-v8a/libdevice.so
objdump -d --start-address=0x416304 --stop-address=0x416354 re/arm64_libs/lib/arm64-v8a/libdevice.so
```

The BLE chunker/assembler code contains candidate per-chunk sequence state and different first/subsequent chunk overhead handling, but decompiler output alone does not establish exact wire byte meanings or all malformed/reorder cases. Treat chunk framing and UUID values as unresolved pending instruction-level validation and captures.

The Java `DeviceType` enum includes `SyrpGenie` along with other Syrp and Manfrotto products. This proves that the app's type enum has a Genie value; it does not prove that the Genie v1 hardware has a BLE radio or that the current protocol implementation is reachable for that device. A protocol compatibility target and transport remain undecided.

## Next analysis items

- Resolve byte 2 and the meaning of byte 3's upper six option bits; cross-check header interpretations against a raw packet capture.
- Trace device selection and model-specific feature gates from app UI/controller into `libdevice.so`.
- Map message IDs to concrete payload fields, widths, signedness, byte order, optionality and limits; record unknown fields explicitly.
- Capture traffic only if a real compatible device/transport is available; preserve raw captures and identify device/app versions.
- Compare candidate messages against the Genie v1 firmware's serial/sync paths. Do not equate this app protocol with the device's wired sync protocol.

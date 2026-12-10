# Manfrotto Motion / Syrp App Features & OpenGenie Porting Matrix

This document catalogs app strings and symbols interpreted as motion-control features. Strings alone do not prove that a feature is supported by Genie v1 or can be safely ported. The device model, protocol paths and hardware constraints must be checked before implementation.

The catalog is based on features found in the official `com.manfrotto.move` app (`re/jadx_manfrotto/resources/res/values/strings.xml` and `libdevice.so` `syrp_protocol` symbols) and evaluates how each feature can be ported to the **Syrp Genie v1** in OpenGenie.

---

## 1. Core Motion & Limits

| App Feature | Evidence (`strings.xml` / `libdevice.so`) | Genie v1 Transferability |
| --- | --- | --- |
| **Teach-In Start & End Points (A / B)** | `joystick_start_and_end_setup_instruction` | **High (Standalone):** Jog carriage to A (save origin), jog to B (save limit). Prevents crashing into slider end-stops. |
| **Bounce / Ping-Pong Loop** | `bounce`, `repeat_count_t` (also `Bounce Back` / `Return & Repeat` strings in `Genie_v2.8.4.bin`) | **High (Standalone):** Oscillate continuously between A and B with configurable repeat count or unlimited loop. |
| **Current-Spike / Obstacle Detection** | `current_spike_keyframe_selected`, `error_over_current_fatal_message` | **High (Standalone):** Monitor motor current/load via `ADC1` (`PA5`) or encoder stall detection to auto-stop or reverse instead of grinding against end-stops. |
| **Ease-In / Ease-Out Ramping** | `ease_in`, `ease_out`, `keyframe_easing` | **High (Standalone):** Smoothly accelerate/decelerate `TIM1` step frequency at start, end, and bounce turnarounds. |
| **Multi-Keyframe Paths** | `device_axis_key_frames`, `keyframe_time_description` | **High (Standalone / App):** Define multiple `(time, position, easing)` waypoints for speed changes mid-slide. |

## 2. Recording & Photography Modes

| App Feature | Evidence (`strings.xml` / `libdevice.so`) | Genie v1 Transferability |
| --- | --- | --- |
| **Continuous vs. Move-Shoot-Move Timelapse** | `parameter_time_lapse_movement_type_continuous_description`, `move_shoot_move`, `move_shoot_delay` | **High (Standalone):** Already supported in hardware; can be enhanced with A–B limits and bounce. |
| **Long Exposure / HDR / Bracketing** | `long_exposure_picker_description`, `parameter_hdr_description` | **High (Standalone):** Hold shutter output (`GPIOA`) for configured duration before advancing. |
| **Stop-Motion (Frame-by-Frame)** | `stop_motion`, `jump_to_frame`, `stop_motion_current_frame_picker_info` | **High (Standalone):** Step to exact frame `N`, trigger/pause, and allow stepping backward/forward between frames. |
| **Live Drive (Manual Speed / Go-To)** | `device_axis_move_at_speed`, `device_axis_move_to_value` | **High (Standalone / App):** Real-time variable speed control via joystick/buttons (or BLE). |
| **Linear Panorama** | `panorama`, `panorama_focal_length_description`, `panorama_aspect_ratio_description` | **Medium (Standalone):** Useful on a panning rig; single-axis linear/panning grid with overlap calculation. |
| **Turntable** | `turntable`, `parameter_turntable_number_of_photos_description` | **Medium (Standalone):** Only applicable when Genie v1 is used in rotary/pan configuration (`N` equal steps + shutter). |

## 3. System & Companion Features

| App Feature | Evidence (`strings.xml` / `libdevice.so`) | Genie v1 Transferability |
| --- | --- | --- |
| **Named Presets (Save / Load / Overwrite)** | `camera_presets`, `load_preset`, `overwrite_existing_preset` | **High (Standalone):** Store A–B limits, speed, easing, and loop presets in I2C EEPROM (`I2C1`). |
| **Preview / Dry Run** | `start_preview` | **High (Standalone):** Fast dry-run from A to B (without firing shutter) to verify framing and clearances. |
| **Wireless Control (BLE / Wi-Fi)** | `syrp_protocol`, `ble_advertising_data` | **Requires Hardware Add-on:** Genie v1 has no built-in radio; requires an external/internal BLE bridge (e.g., ESP32-C3 on `USART2`) or a Genie Mini via Sync cable. |

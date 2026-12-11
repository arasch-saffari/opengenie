# Manfrotto Motion / Syrp App Features & OpenGenie Porting Matrix

This document catalogs app strings and symbols interpreted as motion-control features. These are app-side product concepts, not verified Genie v1 capabilities or implementation recommendations. Strings alone do not prove protocol support, available hardware, safe operation or transferability.

The feature-design reference comes from `com.manfrotto.move` resources (`re/jadx_manfrotto/resources/res/values/strings.xml`) and `syrp_protocol` symbols in `libdevice.so`. See [transport evidence](protocol_catalog.md#original-genie-wired-sync) for the original Genie.

---

## 1. Core Motion & Limits

| App Feature | Evidence (`strings.xml` / `libdevice.so`) | Genie v1 Status |
| --- | --- | --- |
| **Teach-In Start & End Points (A / B)** | `joystick_start_and_end_setup_instruction` | **Unverified:** App concept only; sensor, limits and persistent storage behavior need analysis. |
| **Bounce / Ping-Pong Loop** | `bounce`, `repeat_count_t` (also `Bounce Back` / `Return & Repeat` strings in `Genie_v2.8.4.bin`) | **Unverified:** Strings exist; motion limits, direction changes and driver behavior are unresolved. |
| **Current-Spike / Obstacle Detection** | `current_spike_keyframe_selected`, `error_over_current_fatal_message` | **Unverified:** App strings do not establish a Genie v1 current sensor, encoder or stall detector. |
| **Ease-In / Ease-Out Ramping** | `ease_in`, `ease_out`, `keyframe_easing` | **Unverified:** Timer and motion behavior require code-flow and hardware confirmation. |
| **Multi-Keyframe Paths** | `device_axis_key_frames`, `keyframe_time_description` | **Unverified:** App concept; storage, timing and protocol support for Genie v1 are unknown. |

## 2. Recording & Photography Modes

| App Feature | Evidence (`strings.xml` / `libdevice.so`) | Genie v1 Status |
| --- | --- | --- |
| **Continuous vs. Move-Shoot-Move Timelapse** | `parameter_time_lapse_movement_type_continuous_description`, `move_shoot_move`, `move_shoot_delay` | **Unverified:** App concepts; firmware call paths and behavior need confirmation. |
| **Long Exposure / HDR / Bracketing** | `long_exposure_picker_description`, `parameter_hdr_description` | **Unverified:** Shutter polarity, timing and model support are not established. |
| **Stop-Motion (Frame-by-Frame)** | `stop_motion`, `jump_to_frame`, `stop_motion_current_frame_picker_info` | **Unverified:** App concept; exact frame semantics and Genie v1 support are unknown. |
| **Live Drive (Manual Speed / Go-To)** | `device_axis_move_at_speed`, `device_axis_move_to_value` | **Unverified:** App message names exist; v1 firmware and transport compatibility are unconfirmed. |
| **Linear Panorama** | `panorama`, `panorama_focal_length_description`, `panorama_aspect_ratio_description` | **Unverified:** App concept; axis geometry and lens data requirements need confirmation. |
| **Turntable** | `turntable`, `parameter_turntable_number_of_photos_description` | **Unverified:** Mechanical configuration and required positioning accuracy are unknown. |

## 3. System & Companion Features

| App Feature | Evidence (`strings.xml` / `libdevice.so`) | Genie v1 Status |
| --- | --- | --- |
| **Named Presets (Save / Load / Overwrite)** | `camera_presets`, `load_preset`, `overwrite_existing_preset` | **Unverified:** Do not write EEPROM until its format and recovery are understood. |
| **Preview / Dry Run** | `start_preview` | **Unverified:** Message name is an app-side candidate; v1 behavior is unknown. |
| **Wireless Control (BLE / Wi-Fi)** | `syrp_protocol`, `ble_advertising_data` | **Unverified:** App protocol components exist; Genie v1 radio hardware and transport path are not established. |

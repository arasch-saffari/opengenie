import unittest
from struct import pack

from motion import RampFields, TimerState, select_ramp_fields, update_timer
from sync import DisplayFields, decode_frame, encode_frame


class MotionTest(unittest.TestCase):
    # A distinct little-endian halfword at each offset exposes field swaps.
    block = pack("<38H", *(0xAB00 + offset for offset in range(0, 0x4C, 2)))

    def test_first_ramp_branch_mode_boundaries(self):
        for mode in (1, 2, 3):
            with self.subTest(mode=mode):
                self.assertEqual(
                    select_ramp_fields(self.block, state_948=1, mode_949=mode, state_94a=0),
                    (
                        RampFields(0xAB16, 0xAB18, 0xAB1A, 0xAB1E),
                        RampFields(0xAB16, 0xAB18, 0xAB1C, 0xAB20),
                    ),
                )
        for mode in (0, 4, 255):
            with self.subTest(mode=mode):
                self.assertEqual(
                    select_ramp_fields(self.block, state_948=1, mode_949=mode, state_94a=0),
                    (
                        RampFields(0xAB32, 0xAB34, 0xAB36, 0xAB3A),
                        RampFields(0xAB32, 0xAB34, 0xAB38, 0xAB3C),
                    ),
                )

    def test_second_ramp_branch_reuses_acceleration_field(self):
        self.assertEqual(
            select_ramp_fields(self.block, state_948=0, mode_949=3, state_94a=1),
            (
                RampFields(0xAB24, 0xAB26, 0xAB24, 0xAB2C),
                RampFields(0xAB24, 0xAB26, 0xAB2A, 0xAB2E),
            ),
        )
        self.assertEqual(
            select_ramp_fields(self.block, state_948=1, mode_949=4, state_94a=1),
            (
                RampFields(0xAB40, 0xAB42, 0xAB40, 0xAB48),
                RampFields(0xAB40, 0xAB42, 0xAB46, 0xAB4A),
            ),
        )

    def test_ramp_rejects_bad_size_and_unmodeled_branch(self):
        with self.assertRaises(ValueError):
            select_ramp_fields(self.block[:-1], state_948=1, mode_949=1, state_94a=0)
        with self.assertRaises(ValueError):
            select_ramp_fields(self.block, state_948=0, mode_949=1, state_94a=0)

    def test_timer_scaling_transition_and_compare_update(self):
        old = TimerState(0x80, 1200, 0, 2001, 1000)
        self.assertEqual(
            update_timer(old, 65521, 84_000_000),
            TimerState(0x81, 1200, 83, 65521, 32760),
        )
        self.assertEqual(
            update_timer(old, 65522, 84_000_000),
            TimerState(0x81, 645, 8399, 655, 327),
        )

    def test_timer_override_and_cached_period(self):
        old = TimerState(1, 20, 0, 100, 5)
        self.assertEqual(
            update_timer(old, 12, 1_000_000, override=11),
            TimerState(1, 20, 0, 100, 5),
        )
        self.assertEqual(
            update_timer(old, 12, 1_000_000, override=0),
            TimerState(1, 3, 0, 13, 6),
        )

    def test_timer_word_wrapping(self):
        old = TimerState(0, 20, 0, 100, 5)
        self.assertEqual(
            update_timer(old, -1, 0),
            TimerState(1, 0xFFFFFFF7, 0xFFFF, 1, 0),
        )
        self.assertEqual(
            update_timer(old, -2, 84_000_000),
            TimerState(1, 20, 8399, 85899345, 42949672),
        )


class SyncTest(unittest.TestCase):
    battery_frame = bytes.fromhex("55 aa 11 05 02 02 00 01 07")
    text_frame = bytes.fromhex("55 aa 37 0d 02 24 00 32 2e 38 2e 34 00 41 42 43 44")
    initial = DisplayFields(0, b"\x00" * 10)

    def test_frame_fixtures(self):
        self.assertEqual(decode_frame(self.battery_frame), bytes.fromhex("02 02 00 01 07"))
        self.assertEqual(encode_frame(bytes.fromhex("02 02 00 01 07")), self.battery_frame)
        self.assertEqual(encode_frame(b"\xff"), bytes.fromhex("55 aa 00 01 ff"))
        longest_body = bytes(range(46))
        self.assertEqual(decode_frame(encode_frame(longest_body)), longest_body)

    def test_battery_and_firmware_stores(self):
        battery = self.initial.apply_frame(self.battery_frame)
        self.assertEqual(battery.battery_percent, 70)
        self.assertEqual(battery.firmware_text, self.initial.firmware_text)
        both = battery.apply_frame(self.text_frame)
        self.assertEqual(both, DisplayFields(7, b"2.8.4\x00ABCD"))

    def test_other_selectors_preserve_fields(self):
        for selector in (0x0058, 0x2400, 0x0102):
            with self.subTest(selector=selector):
                body = b"\x02" + selector.to_bytes(2, "little") + b"\x01" * 10
                self.assertEqual(self.initial.apply_frame(encode_frame(body)), self.initial)

    def test_invalid_framing(self):
        for frame in (
            self.battery_frame[:-1],
            self.battery_frame + b"\x00",
            b"\xaa" + self.battery_frame[1:],
            self.battery_frame[:-1] + b"\x06",
            bytes.fromhex("55 aa 00 00"),
        ):
            with self.subTest(frame=frame), self.assertRaises(ValueError):
                decode_frame(frame)
        with self.assertRaises(ValueError):
            encode_frame(bytes(47))

    def test_frame_with_insufficient_selector_data(self):
        for body in (b"\x02", b"\x02\x02\x00\x01", b"\x02\x24\x00" + bytes(9)):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.initial.apply_frame(encode_frame(body))


if __name__ == "__main__":
    unittest.main()

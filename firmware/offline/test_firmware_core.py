import ctypes as c
import os
from pathlib import Path
import random
import shlex
import subprocess
from tempfile import TemporaryDirectory
import unittest

from motion import RampFields, TimerState, select_ramp_fields, update_timer
from sync import DisplayFields, encode_frame


class CFields(c.Structure):
    _fields_ = [(name, c.c_uint16) for name in ("at_0c", "at_10", "at_14", "at_30")]

    def as_model(self):
        return RampFields(*(getattr(self, name) for name, _ in self._fields_))


class CRamps(c.Structure):
    _fields_ = [("acceleration", CFields), ("deceleration", CFields)]


class CTimer(c.Structure):
    _fields_ = [
        ("control", c.c_uint32),
        ("compare", c.c_uint32),
        ("prescaler", c.c_uint16),
        ("period", c.c_uint32),
        ("cached_half_interval", c.c_uint32),
    ]

    def as_model(self):
        return TimerState(*(getattr(self, name) for name, _ in self._fields_))


class CDisplay(c.Structure):
    _fields_ = [("battery_raw", c.c_uint8), ("firmware_text", c.c_uint8 * 10)]

    def as_model(self):
        return DisplayFields(self.battery_raw, bytes(self.firmware_text))


class CAbout(c.Structure):
    _fields_ = [
        ("show_mini_fields", c.c_bool),
        ("battery_percent", c.c_char * 6),
        ("firmware_text", c.c_char * 11),
    ]


class CMenu(c.Structure):
    _fields_ = [("screen", c.c_int), ("about", CAbout), ("selected_row", c.c_uint8)]


class FirmwareCoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        core = Path(__file__).resolve().parents[1] / "core"
        temporary = TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        library = Path(temporary.name) / "opengenie.so"
        subprocess.run(
            shlex.split(os.environ.get("CC", "cc")) + [
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic",
                "-fPIC", "-shared", str(core / "motion.c"), str(core / "sync.c"),
                str(core / "menu.c"),
                "-o", str(library),
            ],
            check=True,
        )
        cls.core = c.CDLL(str(library))
        cls.core.genie_select_ramps.argtypes = [
            c.c_char_p, c.c_size_t, c.c_uint8, c.c_uint8, c.c_uint8, c.POINTER(CRamps),
        ]
        cls.core.genie_select_ramps.restype = c.c_bool
        cls.core.genie_update_timer.argtypes = [
            c.POINTER(CTimer), c.c_int32, c.c_uint32, c.c_int32,
        ]
        cls.core.genie_update_timer.restype = None
        cls.core.genie_sync_encode.argtypes = [
            c.c_char_p, c.c_size_t, c.c_void_p, c.c_size_t,
        ]
        cls.core.genie_sync_encode.restype = c.c_size_t
        cls.core.genie_sync_apply.argtypes = [c.POINTER(CDisplay), c.c_char_p, c.c_size_t]
        cls.core.genie_sync_apply.restype = c.c_int
        cls.core.genie_battery_percent.argtypes = [c.POINTER(CDisplay)]
        cls.core.genie_battery_percent.restype = c.c_uint16
        cls.core.genie_menu_handle_event.argtypes = [
            c.POINTER(CMenu), c.c_uint8, c.c_uint8, c.POINTER(CDisplay),
        ]
        cls.core.genie_menu_handle_event.restype = c.c_bool
        cls.core.genie_menu_selection.argtypes = [c.POINTER(CMenu)]
        cls.core.genie_menu_selection.restype = c.c_char_p

    def test_ramp_branches_match_reference_for_every_mode(self):
        block = bytes(range(76))
        for state_948, state_94a in ((1, 0), (0, 1), (1, 1)):
            for mode in range(256):
                with self.subTest(state_948=state_948, state_94a=state_94a, mode=mode):
                    observed = CRamps()
                    self.assertTrue(self.core.genie_select_ramps(
                        block, len(block), state_948, mode, state_94a, c.byref(observed),
                    ))
                    self.assertEqual(
                        (observed.acceleration.as_model(), observed.deceleration.as_model()),
                        select_ramp_fields(
                            block, state_948=state_948, mode_949=mode, state_94a=state_94a,
                        ),
                    )

    def test_invalid_ramp_input_preserves_output(self):
        ramps = CRamps(CFields(1, 2, 3, 4), CFields(5, 6, 7, 8))
        initial = bytes(ramps)
        block = bytes(76)
        for data, size, state_948, state_94a in (
            (block, 75, 1, 0), (block, 76, 0, 0), (block, 76, 1, 2), (None, 76, 1, 0),
        ):
            self.assertFalse(self.core.genie_select_ramps(
                data, size, state_948, 1, state_94a, c.byref(ramps),
            ))
            self.assertEqual(bytes(ramps), initial)

    def test_timer_boundaries_and_seeded_cases_match_reference(self):
        rng = random.Random(217)
        boundary_intervals = (-2**31, -2, -1, 0, 1, 65520, 65521, 65522, 65523, 2**31 - 1)
        cases = [
            (interval, clock, override)
            for interval in boundary_intervals
            for clock in (0, 999999, 1000000, 120000000, 0xffffffff)
            for override in (0, -2, 12)
        ]
        cases.extend(
            (rng.randrange(-2**31, 2**31), rng.getrandbits(32), rng.choice(boundary_intervals))
            for _ in range(256)
        )
        for interval, clock, override in cases:
            with self.subTest(interval=interval, clock=clock, override=override):
                expected = update_timer(
                    TimerState(0x80, 1200, 0, 2001, 6), interval, clock, override=override,
                )
                observed = CTimer(0x80, 1200, 0, 2001, 6)
                self.core.genie_update_timer(c.byref(observed), interval, clock, override)
                self.assertEqual(observed.as_model(), expected)

    def test_frame_encoding_matches_reference_across_size_envelope(self):
        for size in range(1, 47):
            body = bytes((0xff - i) for i in range(size))
            output = c.create_string_buffer(50)
            length = self.core.genie_sync_encode(body, len(body), output, len(output))
            self.assertEqual(output.raw[:length], encode_frame(body))
        for body, capacity in ((b"", 50), (bytes(47), 50), (b"x", 4)):
            output = c.create_string_buffer(b"\xff" * 50, 50)
            self.assertEqual(self.core.genie_sync_encode(body, len(body), output, capacity), 0)
            self.assertEqual(output.raw, b"\xff" * 50)

    def test_sync_display_updates_and_rejections_match_reference(self):
        battery = bytes.fromhex("55 aa 09 05 02 02 00 01 ff")
        text = encode_frame(b"\x02\x24\x00" + b"12\x00ABCDEFG")
        ignored = encode_frame(b"\x02\x58\x00")
        cases = [
            (battery, 2), (text, 3), (ignored, 1), (battery[:-1], 0), (battery + b"\x00", 0),
            (bytes.fromhex("55 aa 00 00"), 0), (b"\x00" + text[1:], 0),
            (text[:2] + bytes([text[2] ^ 1]) + text[3:], 0),
            (encode_frame(b"\x02\x02\x00\x01"), 0), (encode_frame(b"\x02\x24"), 0),
            (encode_frame(b"\x02\x24\x00" + b"123456789"), 0),
        ]
        observed = CDisplay(4, (c.c_uint8 * 10)(*b"0123456789"))
        expected = observed.as_model()
        for frame, status in cases:
            with self.subTest(frame=frame.hex()):
                if status:
                    expected = expected.apply_frame(frame)
                else:
                    with self.assertRaises(ValueError):
                        expected.apply_frame(frame)
                self.assertEqual(
                    self.core.genie_sync_apply(c.byref(observed), frame, len(frame)), status,
                )
                self.assertEqual(observed.as_model(), expected)
                self.assertEqual(
                    self.core.genie_battery_percent(c.byref(observed)), expected.battery_percent,
                )

    def press(self, menu, event, *, status=0, fields=None):
        if fields is None:
            fields = CDisplay()
        return self.core.genie_menu_handle_event(c.byref(menu), event, status, c.byref(fields))

    def selection(self, menu):
        return self.core.genie_menu_selection(c.byref(menu))

    def test_recording_mode_paths_skip_separators_and_return_to_first_row(self):
        for index, (label, screen) in enumerate((
            (b"Timelapse", 21), (b"Video", 22), (b"Auto start", 5), (b"Settings", 2),
        )):
            with self.subTest(label=label):
                menu = CMenu()
                self.assertFalse(self.press(menu, 2))
                for _ in range(index):
                    self.assertTrue(self.press(menu, 3))
                self.assertEqual(self.selection(menu), label)
                if label == b"Settings":
                    self.assertFalse(self.press(menu, 3))
                self.assertTrue(self.press(menu, 5))
                self.assertEqual(menu.screen, screen)
                self.assertTrue(self.press(menu, 4))
                self.assertEqual(menu.screen, 0)
                self.assertEqual(self.selection(menu), b"Timelapse")
                self.assertFalse(self.press(menu, 4))

    def test_settings_selection_order_and_menu_paths(self):
        labels = (
            b"Help", b"About", b"Camera model", b"Auto off", b"Screen Auto Off", b"Sound",
            b"Time", b"Units", b"Frame rate", b"Date", b"Shutter signal", b"Auto focus",
            b"Load factory defaults",
        )
        menu = CMenu(2)
        self.assertTrue(self.press(menu, 5))
        self.assertEqual(menu.screen, 6)
        self.assertIsNone(self.selection(menu))
        self.assertTrue(self.press(menu, 4))
        self.assertEqual(menu.screen, 2)

        for index, label in enumerate(labels):
            self.assertEqual(self.selection(menu), label)
            if 1 < index < len(labels) - 1:
                self.assertFalse(self.press(menu, 5))
                self.assertEqual(self.selection(menu), label)
            self.assertEqual(self.press(menu, 3), index < len(labels) - 1)

        for index in range(len(labels) - 1, -1, -1):
            self.assertEqual(self.selection(menu), labels[index])
            self.assertEqual(self.press(menu, 2), index != 0)

        for _ in range(len(labels) - 1):
            self.press(menu, 3)
        self.assertTrue(self.press(menu, 5))
        self.assertEqual(menu.screen, 23)
        self.assertFalse(self.press(menu, 5))
        self.assertEqual(menu.screen, 23)
        self.assertTrue(self.press(menu, 4))
        self.assertEqual(menu.screen, 2)
        self.assertEqual(self.selection(menu), b"Help")

    def test_settings_about_transition_respects_dispatch_gate(self):
        menu = CMenu(2)
        self.assertFalse(self.press(menu, 3, status=1))
        self.assertEqual(self.selection(menu), b"Help")
        self.assertTrue(self.press(menu, 3))
        self.assertEqual(self.selection(menu), b"About")
        for event, status in ((5, 1), (255, 0)):
            self.assertFalse(self.press(menu, event, status=status))
            self.assertEqual(menu.screen, 2)

        self.assertTrue(self.press(menu, 5))
        self.assertEqual(menu.screen, 1)
        self.assertFalse(menu.about.show_mini_fields)
        self.assertFalse(self.press(menu, 4, status=1))
        self.assertEqual(menu.screen, 1)
        self.assertTrue(self.press(menu, 4))
        self.assertEqual(menu.screen, 2)
        self.assertEqual(self.selection(menu), b"Help")

    def test_about_snapshots_sync_values_at_entry(self):
        menu = CMenu(2)
        fields = CDisplay()

        battery = bytes.fromhex("55 aa 11 05 02 02 00 01 07")
        text = bytes.fromhex("55 aa 37 0d 02 24 00 32 2e 38 2e 34 00 41 42 43 44")
        self.assertEqual(self.core.genie_sync_apply(c.byref(fields), battery, len(battery)), 2)
        self.assertEqual(self.core.genie_sync_apply(c.byref(fields), text, len(text)), 3)
        self.assertTrue(self.press(menu, 3))
        self.assertTrue(self.press(menu, 5, status=4, fields=fields))
        self.assertTrue(menu.about.show_mini_fields)
        self.assertEqual(menu.about.battery_percent, b" 70%")
        self.assertEqual(menu.about.firmware_text, b"2.8.4")

        new_battery = encode_frame(bytes.fromhex("02 02 00 01 ff"))
        new_text = encode_frame(b"\x02\x24\x00" + b"ABCDEFGHIJ")
        self.assertEqual(self.core.genie_sync_apply(c.byref(fields), new_battery, len(new_battery)), 2)
        self.assertEqual(self.core.genie_sync_apply(c.byref(fields), new_text, len(new_text)), 3)
        self.assertEqual(menu.about.battery_percent, b" 70%")
        self.assertEqual(menu.about.firmware_text, b"2.8.4")

        self.assertTrue(self.press(menu, 4, status=4))
        self.assertTrue(self.press(menu, 3))
        self.assertTrue(self.press(menu, 5, status=4, fields=fields))
        self.assertEqual(menu.about.battery_percent, b"2550%")
        self.assertEqual(menu.about.firmware_text, b"ABCDEFGHIJ")

    def test_about_formats_minimum_width_for_all_battery_bytes(self):
        fields = CDisplay()
        for raw in range(256):
            with self.subTest(raw=raw):
                menu = CMenu(2)
                fields.battery_raw = raw
                self.assertTrue(self.press(menu, 3))
                self.assertTrue(self.press(menu, 5, status=4, fields=fields))
                self.assertEqual(menu.about.battery_percent, f"{raw * 10:3d}%".encode("ascii"))

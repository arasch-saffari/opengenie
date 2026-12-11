"""Pure functions for traced motion setup and timer arithmetic in stock 2.8.4."""

from dataclasses import dataclass
from struct import unpack_from
from typing import Optional, Tuple


@dataclass(frozen=True)
class RampFields:
    at_0c: int
    at_10: int
    at_14: int
    at_30: int


def select_ramp_fields(
    block: bytes, *, state_948: int, mode_949: int, state_94a: int
) -> Tuple[RampFields, RampFields]:
    """Return the setter inputs for the objects at +0x60 and +0x470."""
    if len(block) != 0x4C:
        raise ValueError("expected the 76-byte logical block at 0x0180")
    if any(not 0 <= value <= 0xFF for value in (state_948, mode_949, state_94a)):
        raise ValueError("motion state and mode fields must be bytes")

    first_group = 1 <= mode_949 <= 3
    if state_948 == 1 and state_94a == 0:
        start = 0x16 if first_group else 0x32
        common, second, accel_14, decel_14, accel_30, decel_30 = unpack_from(
            "<6H", block, start
        )
    elif state_94a == 1:
        start = 0x24 if first_group else 0x40
        common, second, decel_14, accel_30, decel_30 = unpack_from(
            "<HH2xHHH", block, start
        )
        accel_14 = common
    else:
        raise ValueError("this motion setup branch is outside the traced model")

    return (
        RampFields(common, second, accel_14, accel_30),
        RampFields(common, second, decel_14, decel_30),
    )


@dataclass(frozen=True)
class TimerState:
    control: int
    compare: int
    prescaler: int
    period: int
    cached_half_interval: int


def update_timer(
    state: TimerState, interval: int, clock_word: int, *, override: Optional[int] = None
) -> TimerState:
    """Model the common memory updates at 0x0800dae8 and 0x0800dd80.

    Pass the second path's signed RAM override explicitly. A zero override
    leaves the caller's interval in effect, as in the firmware.
    """
    if any(
        not -(1 << 31) <= value < (1 << 31)
        for value in (interval, override if override is not None else 0)
    ):
        raise ValueError("interval and override must be signed 32-bit values")
    if not 0 <= clock_word <= 0xFFFFFFFF:
        raise ValueError("clock word must be an unsigned 32-bit value")

    effective_interval = override or interval
    # ASR after adding the sign bit truncates division toward zero.
    half_interval = ((effective_interval + (effective_interval < 0)) >> 1) & 0xFFFFFFFF
    prescaler = (clock_word * 0x431BDE83) >> 50
    if half_interval > 0x7FF8:
        half_interval = (half_interval * 0x51EB851F) >> 37
        prescaler *= 100

    compare = state.compare
    period = state.period
    if half_interval != state.cached_half_interval:
        period = (2 * half_interval + 1) & 0xFFFFFFFF
        if compare > period:
            compare = (period - 10) & 0xFFFFFFFF

    return TimerState(
        control=state.control | 1,
        compare=compare,
        prescaler=(prescaler - 1) & 0xFFFF,
        period=period,
        cached_half_interval=half_interval,
    )

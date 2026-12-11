"""Complete-frame codec and display field model for the traced USART2 path."""

from dataclasses import dataclass, replace


SYNC_BYTES = b"\x55\xaa"
MAX_BODY_SIZE = 0x2E


def encode_frame(body: bytes) -> bytes:
    """Build a bounded fixture using the observed header and checksum."""
    if not 1 <= len(body) <= MAX_BODY_SIZE:
        raise ValueError("frame body must contain 1 to 46 bytes")
    counted_bytes = bytes([len(body)]) + body
    return SYNC_BYTES + bytes([sum(counted_bytes) & 0xFF]) + counted_bytes


def decode_frame(frame: bytes) -> bytes:
    """Read exactly one complete frame in the modeled envelope."""
    if len(frame) < 4 or frame[:2] != SYNC_BYTES:
        raise ValueError("invalid sync header")
    body_size = frame[3]
    if not 1 <= body_size <= MAX_BODY_SIZE or len(frame) != 4 + body_size:
        raise ValueError("invalid frame length")
    if frame[2] != sum(frame[3:]) & 0xFF:
        raise ValueError("checksum mismatch")
    return frame[4:]


@dataclass(frozen=True)
class DisplayFields:
    battery_raw: int
    firmware_text: bytes

    @property
    def battery_percent(self) -> int:
        return self.battery_raw * 10

    def apply_frame(self, frame: bytes) -> "DisplayFields":
        """Apply the two verified field stores to an explicitly supplied state."""
        body = decode_frame(frame)
        if len(body) < 3:
            raise ValueError("frame lacks the two-byte selector")
        selector = int.from_bytes(body[1:3], "little")
        if selector == 0x0002:
            if len(body) < 5:
                raise ValueError("battery frame lacks the byte at frame offset 8")
            return replace(self, battery_raw=body[4])
        if selector == 0x0024:
            if len(body) < 13:
                raise ValueError("firmware-text frame has fewer than ten text bytes")
            return replace(self, firmware_text=body[3:13])
        return self

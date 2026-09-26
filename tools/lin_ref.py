#!/usr/bin/env python3
"""Reference implementation of the LIN frame maths used by the firmware.

Purpose: let anyone (human or agent) check a firmware-side implementation without
a board on the bench. Pure stdlib, no dependencies.

Run `python3 tools/lin_ref.py` to execute the self-test and print the frames the
firmware sends for its presets.

Provenance note: the protected-ID parity rules and the two checksum variants are
from the LIN 2.x / SAE J2602 specifications, which the firmware implements. The
three PID values in SELFTEST are independently known-good (published in the
community reverse-engineering notes for this project). The checksum values the
script prints for the preset frames are computed by THIS implementation and are
therefore a regression baseline for the firmware, not an external citation.
"""

PID_SELFTEST = {0x3C: 0x3C, 0x3D: 0x7D, 0x24: 0x64}

PRESETS = {
    "off":              bytes([0x20, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00]),
    "drl":              bytes([0x21, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00]),
    "park":             bytes([0x22, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00]),
    "park_turn":        bytes([0x32, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00]),
    "low":              bytes([0x24, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00]),
    "low_park":         bytes([0x26, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00]),
    "low_turn_park":    bytes([0x36, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00]),
    "high_park":        bytes([0x2E, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00]),
    "high_park_turn":   bytes([0x3E, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00]),
    "region_lhd":       bytes([0x2E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
}


def protected_id(frame_id: int) -> int:
    """6-bit frame ID -> protected ID (two parity bits in bits 6/7)."""
    i = [(frame_id >> n) & 1 for n in range(6)]
    p0 = i[0] ^ i[1] ^ i[2] ^ i[4]
    p1 = (0 if (i[1] ^ i[3] ^ i[4] ^ i[5]) else 1)
    return (p1 << 7) | (p0 << 6) | (frame_id & 0x3F)


def _fold(s: int) -> int:
    """End-around carry: fold any overflow back into the low byte.

    The fold must happen on the FULL sum — masking to 8 bits first throws the carry
    away and silently shifts every value that overflows (a real bug that was in this
    file until the self-test below caught it).
    """
    while s > 0xFF:
        s = (s & 0xFF) + (s >> 8)
    return s


def checksum_classic(data: bytes) -> int:
    """LIN 1.3: inverted 8-bit sum with end-around carry, data bytes only."""
    return (~_fold(sum(data))) & 0xFF


def checksum_enhanced(pid: int, data: bytes) -> int:
    """LIN 2.x: same sum, but the protected ID is included in the sum."""
    return (~_fold(pid + sum(data))) & 0xFF


def frame_bytes(frame_id: int, data: bytes, enhanced: bool = True) -> bytes:
    """Full on-wire payload after the break: sync 0x55, PID, data, checksum."""
    pid = protected_id(frame_id)
    cs = checksum_enhanced(pid, data) if enhanced else checksum_classic(data)
    return bytes([0x55, pid]) + bytes(data) + bytes([cs])


def selftest() -> None:
    for fid, expected in PID_SELFTEST.items():
        got = protected_id(fid)
        assert got == expected, f"PID for 0x{fid:02X}: got 0x{got:02X}, want 0x{expected:02X}"
        # PID must round-trip: bits 0..5 carry the ID, parity is derived
        assert got & 0x3F == fid, "PID lost the frame ID"
    # parity bits are never both wrong at once for a single-bit ID change
    assert protected_id(0x00) == 0x80, hex(protected_id(0x00))
    assert checksum_classic(b"") == 0xFF
    assert checksum_enhanced(0x00, b"") == 0xFF
    # end-around carry: a sum that overflows 8 bits folds back in, it does not saturate.
    # sum = 0x1FE -> 0xFE + carry 1 = 0xFF -> inverted = 0x00. Truncation would give 0x01.
    assert checksum_classic(bytes([0xFF, 0xFF])) == 0x00
    assert checksum_classic(bytes([0x01])) == 0xFE
    print("selftest: OK")


if __name__ == "__main__":
    selftest()
    print()
    print("Preset frames (enhanced checksum, ID 0x24 unless noted):")
    for name, data in PRESETS.items():
        fr = frame_bytes(0x24, data, enhanced=True)
        print(f"  {name:<16} {' '.join(f'{b:02X}' for b in fr)}")
    d = PRESETS["low"]
    print()
    print(f"low, classic checksum: {' '.join(f'{b:02X}' for b in frame_bytes(0x24, d, enhanced=False))}")

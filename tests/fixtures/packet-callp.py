#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A CALLP with a parallel companion: the link is the next execute packet (SPRUFE8B CALLP).

Usage: IMAGE CASES.json [be]. Load at 0x1000 without analysis.

  1000   CALLP.S1 1100,A3       links 1008, the packet after this one, not 1004
  1004 || ADD.L1X A4,B4,A4      runs once: A4 = 1 + 1
  1008   B.S2 B3                return to 0x9000
  100c   NOP 5
  1100   B.S2X A3               the callee returns through A3
  1104   NOP 5

CALLP takes six cycles (five implied NOPs) and each branch lands after five delay slots, so
the return reaches 0x9000 after 18 cycles. A link to 1004 would run the ADD again (A4 = 3).
ADD and the branches are TI cl6x 8.3.15 words from instruction-timing.py; CALLP is
Figure F-2's 21-bit form with the displacement in words from the fetch packet.
"""

import json
from pathlib import Path
import struct
import sys

CALLP_S1 = 1 << 28 | ((0x1100 - 0x1000) // 4) << 7 | 1 << 4
CODE = {0x1000: CALLP_S1 | 1, 0x1004: 0x02109078, 0x1008: 0x000C0362, 0x100C: 0x00008000,
        0x1100: 0x000C1362, 0x1104: 0x00008000}


def main():
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 4 else "<"
    image = bytearray(0x200)
    for at, word in CODE.items():
        struct.pack_into(endian + "I", image, at - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)
    rows = [dict(name="callp_parallel_companion", entry=0x1000, extent=0x1ff, input={"A4": 1, "B4": 1},
                 expected={"A4": 2, "A3": 0x1008, "PC": 0x9000}, expected_cycles=18)]
    Path(sys.argv[2]).write_text(json.dumps(rows, indent=2) + "\n")


if __name__ == "__main__":
    main()

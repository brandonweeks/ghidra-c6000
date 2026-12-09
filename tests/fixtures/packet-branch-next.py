#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A taken branch whose target is its own next address. IMAGE CASES.json [be].

Load at 0x1000 without analysis. The FREON DSP's compiled code leaves a loop this way: the
exit branch, issued in the loop branch's delay slots, targets the instruction after itself
and lands three cycles after the loop branch.

  1000   B.S1 1080              X, lands in cycle 6
  1004   NOP 2
  1008   [A1] B.S1 100c         Y, issued in X's delay slots, lands in cycle 9 if A1
  100c   NOP 5                  cut short when X lands
  1010   B.S2 B3
  1014   NOP 5
  1080   ADDK.S1 1,A4           cycle 6
  1084   NOP 5                  cut short when Y lands: Y returns to 100c
  1088   MVK.S1 7,A5            only when Y is not taken
  108c   B.S2 B3
  1090   NOP 5

Taken: 100c in cycle 9, B B3 in cycle 14, 0x9000 in cycle 20. Not taken: MVK in cycle 12,
B B3 in cycle 13, 0x9000 in cycle 19. B and NOP words as instruction-timing.py; B
displacements in words from the fetch packet (SPRUFE8B B p.151).
"""
import json
from pathlib import Path
import struct
import sys

A1 = 4 << 29
CODE = {0x1000: (0x80 >> 2) << 7 | 0x10, 0x1004: 0x2000, 0x1008: A1 | 3 << 7 | 0x10, 0x100C: 0x8000,
        0x1010: 0x000C0362, 0x1014: 0x8000, 0x1080: 4 << 23 | 1 << 7 | 0x50, 0x1084: 0x8000,
        0x1088: 5 << 23 | 7 << 7 | 0x28, 0x108C: 0x000C0362, 0x1090: 0x8000}


def main():
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 4 else "<"
    image = bytearray(0x100)
    for at, word in CODE.items():
        struct.pack_into(endian + "I", image, at - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)
    rows = [dict(name="taken_to_next", entry=0x1000, extent=0xff, input={"A1": 1},
                 expected={"A4": 1, "A5": 0, "PC": 0x9000}, expected_cycles=20),
            dict(name="not_taken", entry=0x1000, extent=0xff, input={"A1": 0},
                 expected={"A4": 1, "A5": 7, "PC": 0x9000}, expected_cycles=19)]
    Path(sys.argv[2]).write_text(json.dumps(rows, indent=2) + "\n")


if __name__ == "__main__":
    main()

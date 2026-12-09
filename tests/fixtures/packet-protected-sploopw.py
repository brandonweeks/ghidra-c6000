#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A predicated protected load in an SPLOOPW body. IMAGE CASES.json [be].

Load at 0x1000 without analysis. The first fetch packet has a header with PROT set
(SPRUFE8B 3.10.2.2), so its loads add four NOP cycles. The body is

  cycle 0      [A2] LDW.D1T1 *A4++,A3 || ADDK.S1 -1,A2
  cycles 1-4   the load's four PROT NOP cycles
  cycle 5      NOP                    (SPKERNEL may not follow a multicycle NOP packet, 7.7.3.3)
  cycle 6      SPKERNEL

and [A2] SPLOOPW 7 ends the loop on A2, written in its last loading stage, so dynlen must be
a multiple of ii (7.10.3): 7 only when the predicated load's NOP cycles count, as they do for
a masked protected load (7.7.3.3); 3 otherwise, which is also below ii, an error for
SPLOOPW. A2 = 3 runs three iterations, loading the words 1, 2 and 3 from 0x1800.

The FREON C674x DSP image has such a loop (SPLOOPW 9, dynlen 18 with the NOP cycles).
"""
import json
from pathlib import Path
import struct
import sys

A2 = 5 << 29
CODE = {
    0x1000: 2 << 23 | 3 << 7 | 0x28,                 # MVK.S1 3,A2
    0x1004: 4 << 23 | 0x1800 << 7 | 0x28,            # MVK.S1 0x1800,A4
    0x1008: A2 | 6 << 23 | 0x3E000,                  # [A2] SPLOOPW 7
    0x100C: A2 | 3 << 23 | 4 << 18 | 1 << 13 | 0b1011 << 9 | 0b110 << 4 | 0b01 << 2 | 1,  # [A2] LDW *A4++,A3 ||
    0x1010: 2 << 23 | 0xFFFF << 7 | 0x50,            # ADDK.S1 -1,A2
    0x1014: 0,                                       # NOP
    0x1018: 0x34000,                                 # SPKERNEL
    0x101C: 0xE0100000,                              # header: PROT, all 32-bit, p-bits from the words
    0x1020: 0x000C0362,                              # B.S2 B3
    0x1024: 0x8000,                                  # NOP 5
}


def main():
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 4 else "<"
    image = bytearray(0x1000)
    for at, word in CODE.items():
        struct.pack_into(endian + "I", image, at - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)
    rows = [dict(name="predicated_protected_load", entry=0x1000, start=0x1000, end=0x103f, input={},
                 memory={str(0x1800 + 4 * k): k + 1 for k in range(3)},
                 expected={"A2": 0, "A3": 3, "A4": 0x180C, "PC": 0x9000})]
    Path(sys.argv[2]).write_text(json.dumps(rows, indent=2) + "\n")


if __name__ == "__main__":
    main()

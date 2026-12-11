#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a guarded switch with a case that data covers. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000SwitchCaseDataTest.java prepare marks the entry
and lays an 8-byte string over the case at 0x1040, as the ASCII string analyzer can over
code no flow has reached yet. The dispatch is jump-table.py's first (SPRUFE8B 3.12 CMPLTU,
3.5, 4.2.6):

  1000  MVK/MVKH 0x1100,B5 ; CMPLTU.L2 2,B4,B0 ; [B0] B.S1 0x10a0 (default)
        [!B0] LDW *+B5[B4],B4 ; NOP 4 ; B.S2 B4 (dispatch, at 1018) ; NOP 5
  cases 1020/1040/1060 (B B3 ; NOP 5 each), table at 1100

The case under the string cannot decode. Analysis must still end: counting the failed
decode as a change refixed the function's body, which queued the function for analysis
again, forever.
"""

from pathlib import Path
import struct
import sys


def mvk(cst, reg):
    return 0x2A | ((cst & 0xFFFF) << 7) | (reg << 23)


def mvkh(cst, reg):
    return 0x6A | ((cst & 0xFFFF) << 7) | (reg << 23)


def nop(count):
    return (count - 1) << 13


def b_s1(at, target):
    """B.S1 to target, relative to the fetch packet holding at."""
    return 0x10 | ((((target - (at & ~31)) >> 2) & 0x1FFFFF) << 7)


def cmpltu(cst, src, dst):
    """CMPLTU.L2 cst,src,dst: dst = cst < src."""
    return (0x0014EBDA & ~(0x1F << 13) & ~(0x1F << 18) & ~(0x1F << 23)) | (cst << 13) | (src << 18) | (dst << 23)


B_B3 = 0x362 | (3 << 18)
B_B4 = 0x362 | (4 << 18)
LDW = 0x02148AE6                            # LDW.D2T2 *+B5[B4],B4
B0, NOT_B0 = 0x20000000, 0x30000000

WORDS = {
    0x1000: mvk(0x1100, 5), 0x1004: mvkh(0, 5), 0x1008: cmpltu(2, 4, 0),
    0x100C: B0 | b_s1(0x100C, 0x10A0), 0x1010: NOT_B0 | LDW, 0x1014: nop(4),
    0x1018: B_B4, 0x101C: nop(5),
}
for case in (0x1020, 0x1040, 0x1060, 0x1080, 0x10A0):
    WORDS[case] = B_B3
    WORDS[case + 4] = nop(5)
for i, target in enumerate((0x1020, 0x1040, 0x1060, 0x1080)):
    WORDS[0x1100 + 4 * i] = target


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x120)
    for address, word in WORDS.items():
        struct.pack_into(endian + "I", image, address - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()

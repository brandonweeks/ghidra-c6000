#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Code rewritten in program memory between two runs. IMAGE CASES.json [be].

Load at 0x1000 without analysis.

  1000   MVK.S1 1,A4            rewritten to MVK.S1 2,A4 before the second run
  1004   B.S2 B3
  1008   NOP 5

C6000PacketExecutorTest runs the row, writes the "rewrite" words to program memory and runs it
again on the same executor, which must execute the new instruction: a program that copies code
into place at run time (the FREON DSP's SYS/BIOS fills its interrupt vectors so) is emulated by
writing the copy to program memory. MVK words as packet-interrupt.py.
"""
import json
from pathlib import Path
import struct
import sys

CODE = {0x1000: 4 << 23 | 1 << 7 | 0x28, 0x1004: 0x000C0362, 0x1008: 0x8000}
REWRITE = {0x1000: 4 << 23 | 2 << 7 | 0x28}


def main():
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 4 else "<"
    image = bytearray(0x20)
    for at, word in CODE.items():
        struct.pack_into(endian + "I", image, at - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)
    rows = [dict(name="rewritten_mvk", entry=0x1000, extent=0x1f, input={},
                 rewrite={str(at): word for at, word in REWRITE.items()}, expected={"A4": 2, "PC": 0x9000})]
    Path(sys.argv[2]).write_text(json.dumps(rows, indent=2) + "\n")


if __name__ == "__main__":
    main()

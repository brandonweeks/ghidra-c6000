#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Three instructions whose base mnemonic and timing C6000InstructionTimingTest checks.

Usage: OUTPUT [be]. Load at 0x1000 without analysis. Words are the TI cl6x 8.3.15 output of
landing-pairs.py (-mv6740 --no_compress):

  1000   ADD A4,B4,A4     single-cycle: latency 1
  1004   B B3             branch: latency 1, lands after five delay slots
  1008   NOP 5
"""

from pathlib import Path
import struct
import sys

WORDS = [0x02109078, 0x000C0362, 0x00008000, 0, 0, 0, 0, 0]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    Path(sys.argv[1]).write_bytes(struct.pack((">" if len(sys.argv) == 3 else "<") + "8I", *WORDS))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Maskable interrupts taken between execute packets. IMAGE CASES.json [be].

Load at 0x1000 without analysis. Each row names a packet address at which INT4 becomes pending;
C6000PacketExecutorTest takes it at the first packet boundary from there that is not in the
delay slots of a branch (SPRUFE8B 3.5, branch notes: those packets cannot be interrupted), with
ISTP = 0x1100, so the service fetch packet is 0x1180 (5.1.2).

  1000   MVK.S1 1,A4
  1004   B.S1 1020
  1008   MVK.S1 2,A5            delay slots of 1004: an interrupt pending here waits for 1020
  100c   NOP 4
  1020   MVK.S1 3,A6
  1024   B.S2 B3
  1028   NOP 5                  delay slots of 1024: waits for the landing at 0x9000
  1180   ADDK.S1 16,A7          the service routine
  1184   B.S2 IRP
  1188   NOP 5

Taking the interrupt sets IRP to the packet it replaces, PGIE = GIE, GIE = 0 and saves TSR in
ITSR (5.4.4, Table 5-3); B IRP copies PGIE back to GIE and leaves PGIE set, so CSR ends as 3
(Example 5-13). B words as
packet-branch-next.py, B IRP as irp-nrp.py.
"""
import json
from pathlib import Path
import struct
import sys

CODE = {0x1000: 4 << 23 | 1 << 7 | 0x28, 0x1004: (0x20 >> 2) << 7 | 0x10, 0x1008: 5 << 23 | 2 << 7 | 0x28,
        0x100C: 0x6000, 0x1020: 6 << 23 | 3 << 7 | 0x28, 0x1024: 0x000C0362, 0x1028: 0x8000,
        0x1180: 7 << 23 | 16 << 7 | 0x50, 0x1184: 0x001800E2, 0x1188: 0x8000}


def main():
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 4 else "<"
    image = bytearray(0x200)
    for at, word in CODE.items():
        struct.pack_into(endian + "I", image, at - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)
    after = {"A4": 1, "A5": 2, "A6": 3, "A7": 16, "CSR": 3, "ITSR": 1, "PC": 0x9000}
    rows = [dict(name=name, entry=0x1000, extent=0x1ff, input={"ISTP": 0x1100, "CSR": 1, "TSR": 1},
                 interrupt={"at": at, "n": 4}, expected=dict(after, IRP=irp))
            for name, at, irp in (("before_branch", 0x1004, 0x1004), ("in_delay_slots", 0x1008, 0x1020),
                                  ("in_return_delay_slots", 0x1028, 0x9000))]
    Path(sys.argv[2]).write_text(json.dumps(rows, indent=2) + "\n")


if __name__ == "__main__":
    main()

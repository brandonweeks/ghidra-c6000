#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""C64x+ timing contracts in packet execution (SPRUFE8B). IMAGE CASES.json [be].

Each function returns through B3. Words come from the c6000_decode.sinc constructors, as
pipeline-dp.py builds them; binutils' tic6x disassembler reads them the same way.

  single_cycle_c64x   ADD2, PACKLH2, MAX2 and SSUB write dst in E1 (Delay Slots 0).
  two_cycle_avg2      AVG2's dst is not visible a cycle after issue, and is two cycles after.
  four_cycle_dotpn2   DOTPN2's dst lands at the end of E4.
  late_saturation     SADD writes dst in E1 and CSR.SAT a cycle later (SADD p.422).
  mpyi_e9             MPYI writes dst in E9 (p.334).
  mpyid_split_pair    MPYID writes dst_l in E9, dst_h in E10 (p.335).
  mpyi_late_read      MPYI || MVK changes a source in E2 while MPYI reads it through E4:
                      the executor refuses.
"""
from pathlib import Path
import json, re, struct, sys

RETURN = [0x000C0362, 0x00008000]  # B .S2 B3; NOP 5


def main():
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "be"):
        raise SystemExit(__doc__)
    image = bytearray(0x1000); rows = []; endian = ">" if len(sys.argv) == 4 else "<"
    source = (Path(__file__).resolve().parents[2] / "data/languages/c6000_decode.sinc").read_text().splitlines()

    def op(name, unit, a, b, d):
        line = next(s for s in source if f'"{name}.{unit}1" ' in s)
        fixed = {int(bit): int(value) for bit, value in re.findall(r"\bi(\d+)=(\d)\b", line)}
        return sum(value << bit for bit, value in fixed.items()) | (a << 13) | (b << 18) | (d << 23)

    def mv(src, dst): return (dst << 23) | (src << 18) | 0x58
    def mvk(value, dst): return (dst << 23) | ((value & 0xffff) << 7) | 0x28
    def mvc_csr(dst): return (dst << 23) | (1 << 18) | 0x3e2  # MVC .S2 CSR, Bdst
    def nop(n): return (n - 1) << 13

    def case(name, words, inputs, expected, refused=None):
        entry = 0x1000 + len(rows) * 0x80
        for k, word in enumerate(words + RETURN):
            struct.pack_into(endian + "I", image, entry - 0x1000 + 4 * k, word)
        row = dict(name=name, entry=entry, extent=0x7f, input=inputs, expected=expected)
        if refused: row["executor_refused"] = refused
        rows.append(row)

    old = 0x11111111
    case("single_cycle_c64x",
         [op("ADD2", "L", 4, 5, 6) | 1, op("PACKLH2", "L", 4, 5, 7), op("MAX2", "L", 4, 5, 8) | 1, op("SSUB", "L", 4, 5, 9)],
         {"A4": 0x7ffe0003, "A5": 0x00050001},
         {"A6": 0x80030004, "A7": 0x00030005, "A8": 0x7ffe0003, "A9": 0x7ff90002, "CSR": 0})
    case("two_cycle_avg2", [op("AVG2", "M", 4, 5, 6), mv(6, 7), mv(6, 8)],
         {"A4": 0x00040010, "A5": 0x00020001, "A6": old}, {"A7": old, "A8": 0x00030009})
    case("four_cycle_dotpn2", [op("DOTPN2", "M", 4, 5, 6), nop(2), mv(6, 7), mv(6, 8)],
         {"A4": 0x00030002, "A5": 0x00050004, "A6": old}, {"A7": old, "A8": 7})
    case("late_saturation", [op("SADD", "L", 4, 5, 6), mv(6, 7) | 1, mvc_csr(4), mvc_csr(5)],
         {"A4": 0x7fffffff, "A5": 1, "A6": old}, {"A6": 0x7fffffff, "A7": 0x7fffffff, "B4": 0, "B5": 0x200, "CSR": 0x200})
    case("mpyi_e9", [op("MPYI", "M", 4, 5, 6), nop(7), mv(6, 7), mv(6, 8)],
         {"A4": 1000, "A5": 0xfffffffd, "A6": old}, {"A7": old, "A8": 0xfffff448})
    case("mpyid_split_pair", [op("MPYID", "M", 4, 5, 6), nop(8), mv(6, 8) | 1, mv(7, 9)],
         {"A4": 0x40000001, "A5": 0x10, "A6": old, "A7": old}, {"A6": 0x10, "A7": 4, "A8": 0x10, "A9": old})
    case("mpyi_late_read", [op("MPYI", "M", 4, 5, 6) | 1, mvk(2, 5), nop(9)],
         {"A4": 3, "A5": 5}, {}, refused="changes between the phases")

    Path(sys.argv[1]).write_bytes(image)
    Path(sys.argv[2]).write_text(json.dumps(rows, indent=2) + "\n")


if __name__ == "__main__":
    main()

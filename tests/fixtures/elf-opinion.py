#!/usr/bin/env python3
"""Smallest C6000 ELF, for the loader opinion. Usage: IMAGE [be].

  1000 f: B.S2 B3 ; NOP 5

e_machine is 140 (EM_TI_C6000) and EI_DATA gives the byte order. Imported with
ElfLoader and no -processor, Ghidra must pick C6000:LE:32:default or
C6000:BE:32:default from data/languages/c6000.opinion.
"""

from pathlib import Path
import runpy
import sys

elf = runpy.run_path(str(Path(__file__).with_name("elf-local-label.py")))
TEXT = {0x1000: 0x362 | (3 << 18), 0x1004: 4 << 13}  # B.S2 B3 ; NOP 5
SYMS = [("f", 0x1000, 1, 0)]

if __name__ == "__main__":
    be = len(sys.argv) > 2 and sys.argv[2] == "be"
    Path(sys.argv[1]).write_bytes(elf["build"](be, TEXT, SYMS, 0x20))

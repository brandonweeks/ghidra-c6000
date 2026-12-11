// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Run the delayed-call pass over a non-loaded overlay block, as the ELF loader makes for a section
// such as .shstrtab: re-analysing a whole program hands the pass such ranges, and widening one by
// the MVK/MVKH look-back distance overflowed the overlay space ("Address Overflow in subtract"),
// which aborted the pass (and the late branch pass, which runs it) for the whole program.

import c6000.C6000CallAnalyzer;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.mem.MemoryBlock;

public class C6000OverlayRangeTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		var other = currentProgram.getAddressFactory().getAddressSpace("OTHER");
		MemoryBlock block = currentProgram.getMemory().createInitializedBlock(".shstrtab",
			other.getAddress(0), 0x5f, (byte) 0x2e, monitor, true);
		var set = new AddressSet(block.getStart(), block.getEnd());
		set.add(toAddr(0x1000L), toAddr(0x101fL));
		new C6000CallAnalyzer().added(currentProgram, set, monitor, new MessageLog());
		println("C6000_OVERLAY_RANGE_OK");
	}
}

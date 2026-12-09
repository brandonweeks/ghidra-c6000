// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Check C6000ExecutionPackets.initialized against Memory.getAllInitializedAddressSet.

import c6000.C6000ExecutionPackets;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;

public class C6000InitializedBlocksTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		Memory memory = currentProgram.getMemory();
		// Two adjacent initialized blocks split inside a 4-byte word, an uninitialized block,
		// a gap, another initialized block, and a byte-mapped block over the second block's
		// tail, the uninitialized block and the gap.
		memory.createInitializedBlock("init-a", toAddr(0x8000), 0x1e, (byte) 0, monitor, false);
		memory.createInitializedBlock("init-b", toAddr(0x801e), 0x12, (byte) 0, monitor, false);
		memory.createUninitializedBlock("uninit", toAddr(0x8030), 0x10, false);
		memory.createInitializedBlock("init-d", toAddr(0x8060), 0x20, (byte) 0, monitor, false);
		memory.createByteMappedBlock("mapped", toAddr(0x9000), toAddr(0x8020), 0x40, false);
		int checks = 0;
		for (long[] window : new long[][] { { 0x7ff8, 0x8088 }, { 0x8ff8, 0x9048 } }) {
			for (long at = window[0]; at <= window[1]; at++) {
				for (int length = 1; length <= 8; length++) {
					Address start = toAddr(at), end = toAddr(at + length - 1);
					boolean expected = memory.getAllInitializedAddressSet().contains(start, end);
					if (C6000ExecutionPackets.initialized(memory, start, end) != expected) {
						throw new AssertionError(start + ".." + end + ": expected " + expected);
					}
					checks++;
				}
			}
		}
		println("C6000_INITIALIZED_BLOCKS_OK " + checks);
	}
}

// SPDX-License-Identifier: Apache-2.0
// Execute the pipeline-loop fixture's loops with C6000LoopExecutor: the loop buffer's
// schedule, p-code per instruction and write phases. Expected registers and memory are the
// ones the exact pipeline compiler reaches for the same code.
// @category C6000
import java.nio.file.Files;
import java.nio.file.Paths;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import c6000.C6000LoopExecutor;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.exec.BytesPcodeArithmetic;
import ghidra.pcode.exec.BytesPcodeExecutorState;
import ghidra.pcode.exec.PcodeArithmetic;
import ghidra.pcode.exec.PcodeExecutorStatePiece;
import ghidra.pcode.exec.PcodeStateCallbacks;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;

public class C6000LoopExecutorTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		c6000.C6000PacketContext.prime(currentProgram, monitor);
		var arithmetic = BytesPcodeArithmetic.forLanguage(currentProgram.getLanguage());
		int count = 0;
		for (var element : JsonParser.parseString(Files.readString(Paths.get(getScriptArgs()[0])))
				.getAsJsonArray()) {
			JsonObject row = element.getAsJsonObject();
			String name = row.get("name").getAsString();
			Address entry = toAddr(row.get("entry").getAsLong());
			int extent = row.has("extent") ? row.get("extent").getAsInt() : 0xff;
			new DisassembleCommand(entry, new AddressSet(entry, entry.add(extent)), true)
				.applyTo(currentProgram, monitor);
			Instruction first = getInstructionAt(entry);
			// Rows that do not start at a loop test branches and NOPs around it.
			if (first == null || !first.getMnemonicString().contains("SPLOOP")) continue;

			var state = new BytesPcodeExecutorState(currentProgram.getLanguage(), PcodeStateCallbacks.NONE);
			for (var register : currentProgram.getLanguage().getRegisters()) {
				if (!register.isProcessorContext() && register.getMinimumByteSize() == 4) {
					state.setVar(register, arithmetic.fromConst(0, 4));
				}
			}
			state.setVar(currentProgram.getRegister("B3"), arithmetic.fromConst(0x9000, 4));
			for (var item : row.getAsJsonObject("input").entrySet()) {
				state.setVar(currentProgram.getRegister(item.getKey()),
					arithmetic.fromConst(item.getValue().getAsLong(), 4));
			}
			if (row.has("memory")) {
				for (var item : row.getAsJsonObject("memory").entrySet()) {
					state.setVar(toAddr(Long.parseLong(item.getKey())), 4, false,
						arithmetic.fromConst(item.getValue().getAsLong(), 4));
				}
			}

			var result = C6000LoopExecutor.execute(currentProgram, state, entry, 400);
			if (result.stop != C6000LoopExecutor.Stop.BRANCH || result.target.getOffset() != 0x9000) {
				throw new AssertionError(name + " stopped by " + result.stop + " at " + result.target);
			}
			for (var expected : row.getAsJsonObject("expected").entrySet()) {
				long value = arithmetic.toLong(state.getVar(currentProgram.getRegister(expected.getKey()),
					PcodeExecutorStatePiece.Reason.INSPECT), PcodeArithmetic.Purpose.INSPECT);
				if (value != expected.getValue().getAsLong()) {
					throw new AssertionError(name + " " + expected.getKey() + "=" + Long.toHexString(value) +
						" expected=" + Long.toHexString(expected.getValue().getAsLong()));
				}
			}
			if (row.has("expected_memory")) {
				for (var item : row.getAsJsonObject("expected_memory").entrySet()) {
					long value = arithmetic.toLong(state.getVar(toAddr(Long.parseLong(item.getKey())), 4,
						false, PcodeExecutorStatePiece.Reason.INSPECT), PcodeArithmetic.Purpose.INSPECT);
					if (value != item.getValue().getAsLong()) {
						throw new AssertionError(name + " memory " + item.getKey() + "=" +
							Long.toHexString(value) + " expected=" + Long.toHexString(item.getValue().getAsLong()));
					}
				}
			}
			// The compiler counts cycles until the return lands, from the SPLOOP packet.
			if (row.has("expected_cycles") && result.cycles != row.get("expected_cycles").getAsInt()) {
				throw new AssertionError(name + " cycles=" + result.cycles + " expected=" +
					row.get("expected_cycles"));
			}
			count++;
		}
		if (count < 40) throw new AssertionError("only " + count + " loops executed");
		println("C6000_LOOP_EXECUTOR_OK loops=" + count);
	}
}

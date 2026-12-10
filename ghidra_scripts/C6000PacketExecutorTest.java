// SPDX-License-Identifier: Apache-2.0
// Execute an exact-schedule fixture's functions with C6000PacketExecutor and check that each
// reaches the registers, memory and cycle count the pipeline compiler reaches for the same
// code. Execution ends at the return address B3 = 0x9000, which a large fixture may also use for
// a function, or where control leaves the function's bytes: the row's start to end, or entry to
// entry + extent (default 0x1ff, the fixtures' spacing).
// Arguments: the fixture's cases.json, then the presets its own test applies before a row's
// inputs: REGISTER=value, mem:ADDRESS=word, fill:ADDRESS:LENGTH=byte. Rows the compiler
// refuses are skipped. A row with "executor_refused" must be refused by the executor with a
// message containing that text. A row with "interrupt": {"at": ADDRESS, "n": N} makes maskable
// interrupt N pending once the packet at ADDRESS is reached and takes it at the first packet
// boundary from there where the executor is interruptible. A row with "rewrite": {ADDRESS: word}
// is run once, then those words are written to program memory and it is run again on the same
// executor; the expectations are the second run's.
// @category C6000
import java.nio.file.Files;
import java.nio.file.Paths;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import c6000.C6000PacketExecutor;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.exec.BytesPcodeArithmetic;
import ghidra.pcode.exec.BytesPcodeExecutorState;
import ghidra.pcode.exec.PcodeArithmetic;
import ghidra.pcode.exec.PcodeExecutorStatePiece;
import ghidra.pcode.exec.PcodeStateCallbacks;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;

public class C6000PacketExecutorTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		c6000.C6000PacketContext.prime(currentProgram, monitor);
		var arithmetic = BytesPcodeArithmetic.forLanguage(currentProgram.getLanguage());
		Address ret = toAddr(0x9000);
		int count = 0;
		for (var element : JsonParser.parseString(Files.readString(Paths.get(getScriptArgs()[0])))
				.getAsJsonArray()) {
			JsonObject row = element.getAsJsonObject();
			if (row.has("refused")) continue;
			String name = row.get("name").getAsString();
			Address entry = toAddr(row.get("entry").getAsLong());
			int extent = row.has("extent") ? row.get("extent").getAsInt() : 0x1ff;
			Address start = row.has("start") ? toAddr(row.get("start").getAsLong()) : entry;
			Address end = row.has("end") ? toAddr(row.get("end").getAsLong()) : entry.add(extent);
			// All of it: a loop in a branch's delay slots is not reached by flow.
			var body = new AddressSet(start, end);
			new DisassembleCommand(body, body, false).applyTo(currentProgram, monitor);

			var state = new BytesPcodeExecutorState(currentProgram.getLanguage(), PcodeStateCallbacks.NONE);
			for (var register : currentProgram.getLanguage().getRegisters()) {
				if (!register.isProcessorContext() && register.getMinimumByteSize() == 4) {
					state.setVar(register, arithmetic.fromConst(0, 4));
				}
			}
			state.setVar(currentProgram.getRegister("B3"), arithmetic.fromConst(ret.getOffset(), 4));
			for (String preset : java.util.Arrays.copyOfRange(getScriptArgs(), 1, getScriptArgs().length)) {
				String[] kv = preset.split("=", 2);
				long value = Long.decode(kv[1]);
				if (kv[0].startsWith("fill:")) {
					String[] at = kv[0].split(":");
					byte[] bytes = new byte[Integer.decode(at[2])];
					java.util.Arrays.fill(bytes, (byte) value);
					state.setVar(toAddr(Long.decode(at[1])), bytes.length, false, bytes);
				}
				else if (kv[0].startsWith("mem:")) {
					state.setVar(toAddr(Long.decode(kv[0].substring(4))), 4, false, arithmetic.fromConst(value, 4));
				}
				else {
					state.setVar(currentProgram.getRegister(kv[0]), arithmetic.fromConst(value, 4));
				}
			}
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

			if (row.has("memory64")) {
				for (var item : row.getAsJsonObject("memory64").entrySet()) {
					state.setVar(toAddr(Long.parseLong(item.getKey())), 8, false,
						arithmetic.fromConst(item.getValue().getAsLong(), 8));
				}
			}
			C6000PacketExecutor.Result result;
			try {
				var executor = new C6000PacketExecutor(currentProgram, state);
				JsonObject irq = row.has("interrupt") ? row.getAsJsonObject("interrupt") : null;
				boolean[] pending = { false }, taken = { false };
				java.util.function.Predicate<Address> stop = pc -> {
					if (irq != null && !taken[0] && pc.getOffset() == irq.get("at").getAsLong()) pending[0] = true;
					if (pending[0] && !taken[0] && executor.interruptible()) return true;
					return pc.equals(ret) || pc.compareTo(start) < 0 || pc.compareTo(end) > 0;
				};
				result = executor.run(entry, stop, 1000);
				if (row.has("rewrite")) {
					for (var item : row.getAsJsonObject("rewrite").entrySet()) {
						Address at = toAddr(Long.parseLong(item.getKey()));
						clearListing(at);
						currentProgram.getMemory().setInt(at, (int) item.getValue().getAsLong());
					}
					new DisassembleCommand(entry, null, true).applyTo(currentProgram, monitor);
					result = executor.run(entry, stop, 1000);
				}
				if (pending[0] && !taken[0] && result.stop == C6000PacketExecutor.Stop.STOP_ADDRESS) {
					taken[0] = true;
					result = executor.run(executor.interrupt(irq.get("n").getAsInt(), result.pc), stop, 1000);
				}
				if (irq != null && !taken[0]) throw new AssertionError(name + ": the interrupt was not taken");
			}
			catch (UnsupportedOperationException e) {
				if (row.has("executor_refused") && String.valueOf(e.getMessage())
						.contains(row.get("executor_refused").getAsString())) {
					count++;
					continue;
				}
				throw new AssertionError(name + ": " + e, e);
			}
			catch (RuntimeException e) {
				throw new AssertionError(name + ": " + e, e);
			}
			if (row.has("executor_refused")) throw new AssertionError(name + " was not refused");
			if (result.stop != C6000PacketExecutor.Stop.STOP_ADDRESS) {
				throw new AssertionError(name + " stopped by " + result.stop + " at " + result.pc);
			}
			for (var expected : row.getAsJsonObject("expected").entrySet()) {
				long want = expected.getValue().getAsLong();
				long value = expected.getKey().equals("PC") ? result.pc.getOffset() :
					arithmetic.toLong(state.getVar(currentProgram.getRegister(expected.getKey()),
						PcodeExecutorStatePiece.Reason.INSPECT), PcodeArithmetic.Purpose.INSPECT);
				if (value != want) {
					throw new AssertionError(name + " " + expected.getKey() + "=" + Long.toHexString(value) +
						" expected=" + Long.toHexString(want));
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
			// The fixtures name the compiler's cycle count expected_cycles or cycles.
			for (String key : new String[] { "expected_cycles", "cycles" }) {
				if (row.has(key) && result.cycles != row.get(key).getAsInt()) {
					throw new AssertionError(name + " cycles=" + result.cycles + " expected=" + row.get(key));
				}
			}
			count++;
		}
		if (count == 0) throw new AssertionError("no functions executed");
		println("C6000_PACKET_EXECUTOR_OK functions=" + count);
	}
}

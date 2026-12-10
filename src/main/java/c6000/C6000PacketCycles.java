/* ###
 * Copyright 2026 ghidra-c6000 contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 */
package c6000;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;

import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.app.util.PseudoInstruction;
import ghidra.pcode.exec.BytesPcodeExecutorState;
import ghidra.pcode.exec.PcodeArithmetic;
import ghidra.pcode.exec.PcodeArithmetic.Purpose;
import ghidra.pcode.exec.PcodeExecutor;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeExecutorStatePiece;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.pcode.exec.PcodeFrame;
import ghidra.pcode.exec.PcodeStateCallbacks;
import ghidra.pcode.exec.PcodeUseropLibrary;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/**
 * Concrete execution of C6000 execute packets with their write latencies.
 *
 * <p>Every instruction issued in a cycle reads the state as it was when the cycle began. Its
 * register writes are held back and land at the end of the cycle its
 * {@link C6000InstructionTiming} phase names: phase 1 at the end of the issue cycle, a load's
 * data at phase 5 while its address update lands at phase 1, a DP pair's high word one phase
 * after its low word (SPRUFE8B 4.2). Memory reads and writes happen at issue. Their order
 * against each other is the order the hardware gives them, because loads and stores reach
 * memory in the same phase. A branch to program memory lands five cycles after the cycle
 * that issued it (3.5).
 */
final class C6000PacketCycles {
	private static final Set<String> LOOP_CONTROL = Set.of("c6000_sploop", "c6000_sploopd",
		"c6000_sploopw", "c6000_spkernel", "c6000_spmask");
	private record Write(long offset, byte value, int op, long output, int size) { }
	/** A byte landing; a sticky status byte is ORed in. */
	private record Commit(long offset, byte value, boolean or) { }
	/**
	 * An instruction that reads source words after E1 (SPRUFE8B 4.2.9--4.2.16, MPYI, MPYID),
	 * evaluated once its last read phase has passed. {@code inputs} holds each register byte
	 * it reads as of its read phase: E1 for the predicate and the words read only in E1.
	 * {@code phases} maps a byte read later to the phases that sample it. The p-code up to
	 * the predicate guard, op {@code guard}, reads {@code predicate}: the E1 state.
	 */
	private record LateRead(Instruction instruction, boolean buffered, Address next, int issued,
			int cycles, Map<Long, Byte> inputs, Map<Long, Integer> phases, Map<Long, Byte> predicate,
			int guard, String[] unstable) { }

	private final Program program;
	private final SleighLanguage language;
	private final PcodeExecutorState<byte[]> state;
	private final PcodeArithmetic<byte[]> arithmetic;
	private final AddressSpace registers;
	private final TreeMap<Integer, List<Commit>> commits = new TreeMap<>();
	/** P-code by address, with the bytes it was decoded from. */
	private record Decoded(byte[] bytes, PcodeOp[] ops) { }
	private final Map<Address, Decoded> code = new HashMap<>();
	private final TreeMap<Integer, Address> landings = new TreeMap<>();
	private final List<LateRead> lateReads = new ArrayList<>();
	private int now;
	private boolean idle;

	C6000PacketCycles(Program program, PcodeExecutorState<byte[]> state) {
		this.program = program;
		this.language = (SleighLanguage) program.getLanguage();
		this.state = state;
		this.arithmetic = state.getArithmetic();
		this.registers = language.getAddressFactory().getRegisterSpace();
	}

	PcodeExecutorState<byte[]> state() { return state; }

	/** The cycle that issues next. */
	int now() { return now; }

	/** Whether a branch has issued and not yet landed. */
	boolean branchPending() { return !landings.isEmpty(); }

	/** Whether a branch lands in the cycle that issues next: its target is fetched instead. */
	boolean landing() { return landings.containsKey(now); }

	Address landingTarget() { return landings.get(now); }

	/** The branch target landing in the cycle that issues next, no longer pending. */
	Address takeLanding() { return landings.remove(now); }

	/** Whether an IDLE has issued since the last call. */
	boolean takeIdle() {
		boolean issued = idle;
		idle = false;
		return issued;
	}

	void set(Register register, long value) {
		state.setVar(register, arithmetic.fromConst(value, register.getMinimumByteSize()));
	}

	/**
	 * Issue instructions in the current cycle. Buffered instructions are those a loop buffer
	 * issues: they may not branch.
	 */
	void issue(List<Instruction> instructions, boolean buffered) {
		issue(instructions, buffered, null);
	}

	/**
	 * Issue an execute packet fetched from program memory; {@code next} is the address of the
	 * execute packet after it, the link a CALLP in it writes (SPRUFE8B CALLP).
	 */
	void issue(List<Instruction> instructions, boolean buffered, Address next) {
		for (Instruction instruction : instructions) execute(instruction, buffered, next);
	}

	/** Land the writes due in this cycle and move to the next. */
	void endCycle() {
		List<Commit> due = commits.remove(now);
		if (due != null) for (Commit commit : due) land(commit);
		now++;
		// The state now is what the next cycle reads: the late phases sample it.
		for (var iterator = lateReads.iterator(); iterator.hasNext();) {
			LateRead late = iterator.next();
			int phase = now - late.issued + 1;
			for (var sampled : late.phases.entrySet()) {
				if ((sampled.getValue() & 1 << phase - 1) == 0) continue;
				long offset = sampled.getKey();
				byte value = current(offset);
				boolean first = (sampled.getValue() & (1 << phase - 1) - 1) == 0;
				if (!first && late.inputs.get(offset) != value) {
					late.unstable[0] = "a source word of " + late.instruction + " at " +
						late.instruction.getAddress() + " changes between the phases that read it";
				}
				late.inputs.put(offset, value);
			}
			if (phase == late.cycles) {
				iterator.remove();
				// A word that changes between its reads is harmless when the predicate is false.
				perform(late.instruction, late.buffered, late.next, late.issued,
					new Overlay(late.inputs, late.predicate, late.guard), late.unstable[0]);
			}
		}
	}

	/** Land every write still in flight, in cycle order. */
	void drain() {
		while (!lateReads.isEmpty()) endCycle();
		while (!commits.isEmpty()) for (Commit commit : commits.pollFirstEntry().getValue()) land(commit);
	}

	private byte current(long offset) {
		return state.getVar(registers, offset, 1, false, Reason.EXECUTE_READ)[0];
	}

	private byte landed(Commit commit) {
		return commit.or ? (byte) (commit.value | current(commit.offset)) : commit.value;
	}

	private void land(Commit commit) {
		state.setVar(registers, commit.offset, 1, false, new byte[] { landed(commit) });
	}

	private void execute(Instruction listed, boolean buffered, Address next) {
		String name = C6000InstructionTiming.baseMnemonic(listed);
		int reading = C6000InstructionTiming.operandReadCycles(name);
		if (reading == 1) {
			perform(listed, buffered, next, now, new Overlay(Map.of(), Map.of(), -1), null);
			return;
		}
		// Read the predicate and every source byte now, as E1 does; the words read later are
		// sampled again at their phases.
		PcodeOp[] ops = pcode(listed);
		Map<Long, Byte> inputs = new HashMap<>();
		for (PcodeOp op : ops) {
			for (Varnode input : op.getInputs()) {
				if (!input.isRegister()) continue;
				for (int k = 0; k < input.getSize(); k++) inputs.put(input.getOffset() + k, current(input.getOffset() + k));
			}
		}
		Map<Long, Integer> phases = new HashMap<>();
		boolean bigEndian = language.isBigEndian();
		for (var read : C6000InstructionTiming.operandReads(name)) {
			Register source = listed.getRegister(read.operand());
			if (source == null) continue;
			long word = source.getAddress().getOffset();
			if (source.getMinimumByteSize() == 8) word += read.high() == bigEndian ? 0 : 4;
			else if (read.high()) throw new UnsupportedOperationException(name + " source is not a pair at " + listed.getAddress());
			for (int k = 0; k < 4; k++) phases.put(word + k, read.phases());
		}
		// The predicate is read in E1 (SPRUFE8B 3.7): the guard, the first CBRANCH, which
		// skips the rest of the instruction, is evaluated on the E1 state.
		int guard = -1;
		if (listed.getMnemonicString().trim().startsWith("[")) {
			for (int n = 0; n < ops.length; n++) {
				PcodeOp op = ops[n];
				if (op.getOutput() != null && op.getOutput().isRegister()) break;
				if (op.getOpcode() == PcodeOp.CBRANCH) {
					if (op.getInput(0).isConstant() && n + op.getInput(0).getOffset() == ops.length) guard = n;
					break;
				}
			}
			if (guard < 0) throw new UnsupportedOperationException("no predicate guard in " + listed + " at " + listed.getAddress());
		}
		lateReads.add(new LateRead(listed, buffered, next, now, reading, inputs, phases, Map.copyOf(inputs), guard,
			new String[1]));
	}

	/**
	 * Run the instruction's p-code on {@code overlay} and schedule its writes from cycle
	 * {@code issued}; {@code refusal}, when set, is thrown if it writes anything.
	 */
	private void perform(Instruction listed, boolean buffered, Address next, int issued, Overlay overlay,
			String refusal) {
		String name = C6000InstructionTiming.baseMnemonic(listed);
		// SPRUFE8B IDLE p.274: instruction type NOP. The exact schedules refuse it; here it
		// stops execution (C6000PacketExecutor.Stop.IDLE).
		var contract = name.equals("IDLE") ? java.util.OptionalInt.of(1) : C6000InstructionTiming.latency(name);
		if (contract.isEmpty()) {
			throw new UnsupportedOperationException("no timing contract for " + name + " at " + listed.getAddress());
		}
		int latency = contract.getAsInt();
		PcodeOp[] ops = pcode(listed);
		boolean memory = C6000InstructionTiming.isLoad(name) || C6000InstructionTiming.isStore(name);
		Set<Integer> loaded = memory ? C6000MemoryWritePhases.loadWrites(ops) : Set.of();

		// SPRUFE8B 2.8.4, 2.8.8, 4.2: the status bits an instruction raises are sticky. It writes
		// FLAG | events; the events land and join the register, so an MVC that clears it in
		// between is kept.
		Set<Long> flagRegisters = new java.util.HashSet<>();
		boolean lateSaturation = C6000InstructionTiming.raisesSaturationLate(name);
		for (String register : name.equals("ABS") || lateSaturation ? List.of("CSR", "SSR") :
				name.equals("MVC") ? List.<String> of() : List.of("FADCR", "FAUCR", "FMCR")) {
			Register r = program.getRegister(register);
			if (r != null) flagRegisters.add(r.getAddress().getOffset());
		}
		Exec exec = new Exec(overlay, listed, buffered, flagRegisters);
		PcodeFrame frame = exec.begin(Arrays.asList(ops),
			PcodeUseropLibrary.<byte[]> nil().getSymbols(language));
		int steps = 0;
		while (!frame.isFinished()) {
			if (++steps > 100_000) throw new IllegalStateException("p-code step bound at " + listed.getAddress());
			overlay.op = frame.index();
			overlay.current = ops[frame.index()];
			exec.step(frame, PcodeUseropLibrary.nil());
		}
		if (refusal != null && (!overlay.writes.isEmpty() || !overlay.events.isEmpty())) {
			throw new UnsupportedOperationException(refusal);
		}

		// The decoded link is inst_next, the instruction after CALLP; the hardware links the
		// execute packet after CALLP's, past its parallel companions.
		if (name.equals("CALLP")) {
			if (next == null) throw new UnsupportedOperationException("CALLP outside a fetched packet at " + listed.getAddress());
			byte[] link = arithmetic.fromConst(next.getOffset(), 4);
			for (String side : List.of("A3", "B3")) {
				long base = program.getRegister(side).getAddress().getOffset();
				for (int k = 0; k < overlay.writes.size(); k++) {
					Write write = overlay.writes.get(k);
					if (write.offset >= base && write.offset < base + 4) {
						overlay.writes.set(k, new Write(write.offset, link[(int) (write.offset - base)], write.op,
							write.output, write.size));
					}
				}
			}
		}
		boolean bigEndian = language.isBigEndian();
		var phase = C6000InstructionTiming.resultPhase(name);
		for (var event : overlay.events.entrySet()) {
			byte[] bits = event.getValue();
			for (int k = 0; k < bits.length; k++) {
				commits.computeIfAbsent(issued + latency - 1, c -> new ArrayList<>())
					.add(new Commit(event.getKey() + k, bits[k], true));
			}
		}
		for (Write write : overlay.writes) {
			long offset = write.offset;
			if (flagRegisters.contains(offset & ~3L)) continue;
			int at;
			if (memory) {
				at = loaded.contains(write.op) ? 5 : 1;
			}
			else {
				Register register = language.getRegister(registers.getAddress(write.output), write.size);
				String written = register == null ? "" : register.getName();
				boolean flags = (Set.of("FADCR", "FAUCR", "FMCR").contains(written) && !name.equals("MVC")) ||
					((name.equals("ABS") || lateSaturation) && Set.of("CSR", "SSR").contains(written));
				at = lateSaturation && !flags ? latency - 1 : latency;
				if (phase.isPresent()) at = phase.getAsInt();
				if (write.size == 8 && C6000InstructionTiming.splitsPairWrite(name)) {
					long high = write.output + (bigEndian ? 0 : 4);
					if (offset >= high && offset < high + 4) at++;
				}
			}
			if (at < 1) continue;
			commits.computeIfAbsent(issued + at - 1, k -> new ArrayList<>()).add(new Commit(offset, write.value, false));
		}
	}

	/** Whether the instruction's predicate, read as the cycle began, holds (SPRUFE8B 3.7). */
	private boolean predicateTrue(Instruction instruction) {
		var predicate = java.util.regex.Pattern.compile("\\[(!?)([AB][012])\\]").matcher(instruction.getMnemonicString());
		if (!predicate.find()) return true;
		Register register = program.getRegister(predicate.group(2));
		boolean nonzero = arithmetic.isTrue(state.getVar(register, Reason.EXECUTE_READ), Purpose.CONDITION);
		return predicate.group(1).isEmpty() == nonzero;
	}

	/**
	 * The instruction at {@code at} as the hardware executes it: decode fields from the bytes
	 * of its fetch packet, without packet staging or a proven delay window. It need not be
	 * disassembled.
	 */
	/**
	 * The p-code of the instruction at {@code listed}'s address, decoded again when its bytes in
	 * program memory have changed since: a caller may write code there between runs.
	 */
	private PcodeOp[] pcode(Instruction listed) {
		byte[] bytes;
		try {
			bytes = listed.getBytes();
		}
		catch (MemoryAccessException e) {
			throw new IllegalStateException("cannot read " + listed.getAddress(), e);
		}
		Decoded decoded = code.get(listed.getAddress());
		if (decoded == null || !Arrays.equals(decoded.bytes(), bytes)) {
			decoded = new Decoded(bytes, decode(program, listed.getAddress()).getPcode());
			code.put(listed.getAddress(), decoded);
		}
		return decoded.ops();
	}

	static PseudoInstruction decode(Program program, Address at) {
		try {
			var language = program.getLanguage();
			var context = new ProcessorContextImpl(language);
			var value = program.getProgramContext().getRegisterValue(language.getContextBaseRegister(), at);
			if (value != null) context.setRegisterValue(value);
			for (var field : C6000PacketContext.physicalDecodeFields(program, at).entrySet()) {
				setContext(program, context, field.getKey(), field.getValue());
			}
			setContext(program, context, "c_flow_delay", 0);
			setContext(program, context, "c_schedule_entry", 0);
			setContext(program, context, "c_branch_terminal", 1);
			C6000PacketStagingAnalyzer.unstage(program, context);
			MemBuffer bytes = new DumbMemBufferImpl(program.getMemory(), at);
			var prototype = language.parse(bytes, context, false);
			return new PseudoInstruction(program, at, prototype, bytes, context);
		}
		catch (Exception e) {
			throw new IllegalStateException("cannot decode " + at, e);
		}
	}

	private static void setContext(Program program, ProcessorContextImpl context, String name, int value) {
		Register register = program.getRegister(name);
		if (register != null) context.setRegisterValue(new RegisterValue(register, BigInteger.valueOf(value)));
	}

	/** Executes one instruction's p-code; program branches become pending landings. */
	private final class Exec extends PcodeExecutor<byte[]> {
		private final Instruction instruction;
		private final boolean buffered;
		private final Overlay overlay;
		private final Set<Long> flagRegisters;

		Exec(Overlay overlay, Instruction instruction, boolean buffered, Set<Long> flagRegisters) {
			super(C6000PacketCycles.this.language, C6000PacketCycles.this.arithmetic, overlay, Reason.EXECUTE_READ);
			this.instruction = instruction;
			this.buffered = buffered;
			this.overlay = overlay;
			this.flagRegisters = flagRegisters;
		}

		@Override
		public void stepOp(PcodeOp op, PcodeFrame frame, PcodeUseropLibrary<byte[]> library) {
			var out = op.getOutput();
			if (out != null && out.isRegister() && flagRegisters.contains(out.getOffset() & ~3L)) {
				int other = op.getOpcode() != PcodeOp.INT_OR ? -1 :
					op.getInput(0).isRegister() && op.getInput(0).getOffset() == out.getOffset() ? 1 :
					op.getInput(1).isRegister() && op.getInput(1).getOffset() == out.getOffset() ? 0 : -1;
				if (other < 0) {
					throw new UnsupportedOperationException("status update is not FLAG | events at " + instruction.getAddress());
				}
				byte[] bits = state.getVar(op.getInput(other), reason);
				overlay.events.merge(out.getOffset(), bits.clone(), (a, b) -> {
					byte[] merged = a.clone();
					for (int k = 0; k < merged.length; k++) merged[k] |= b[k];
					return merged;
				});
			}
			super.stepOp(op, frame, library);
		}

		@Override
		public void executeBranch(PcodeOp op, PcodeFrame frame) {
			if (op.getInput(0).isConstant()) super.executeBranch(op, frame);
			else take(op.getInput(0).getAddress(), frame);
		}

		@Override
		public void executeConditionalBranch(PcodeOp op, PcodeFrame frame) {
			if (op.getInput(0).isConstant()) {
				super.executeConditionalBranch(op, frame);
				return;
			}
			if (arithmetic.isTrue(state.getVar(op.getInput(1), reason), Purpose.CONDITION)) {
				take(op.getInput(0).getAddress(), frame);
			}
		}

		@Override
		public void executeIndirectBranch(PcodeOp op, PcodeFrame frame) { indirect(op, frame); }

		@Override
		public void executeReturn(PcodeOp op, PcodeFrame frame) { indirect(op, frame); }

		@Override
		public void executeIndirectCall(PcodeOp op, PcodeFrame frame) { indirect(op, frame); }

		@Override
		public void executeCall(PcodeOp op, PcodeFrame frame, PcodeUseropLibrary<byte[]> library) {
			take(op.getInput(0).getAddress(), frame);
		}

		@Override
		public void executeCallother(PcodeOp op, PcodeFrame frame, PcodeUseropLibrary<byte[]> library) {
			String name = language.getUserDefinedOpName(getCallotherOpNumber(op));
			if (name.equals("c6000_idle")) {
				idle = true;
				return;
			}
			// Loop-buffer commands: the loop executor applies them to the schedule.
			if (!LOOP_CONTROL.contains(name)) {
				throw new UnsupportedOperationException(name + " at " + instruction.getAddress());
			}
		}

		private void indirect(PcodeOp op, PcodeFrame frame) {
			long target = arithmetic.toLong(state.getVar(op.getInput(0), reason), Purpose.BRANCH);
			take(instruction.getAddress().getNewAddress(target), frame);
		}

		private void take(Address target, PcodeFrame frame) {
			frame.finishAsBranch();
			// A predicated branch not taken leaves its instruction through inst_next. A branch
			// taken to the next address, its own target, is still a branch: it lands after its
			// delay slots, over any branch already in flight.
			if (target.equals(instruction.getMaxAddress().next()) &&
				!(Arrays.asList(instruction.getFlows()).contains(target) && predicateTrue(instruction))) {
				return;
			}
			if (buffered) throw new UnsupportedOperationException("branch from the loop buffer at " + instruction.getAddress());
			// A branch may issue in another's delay slots; two cannot land together.
			if (landings.putIfAbsent(now + 6, target) != null) {
				throw new UnsupportedOperationException("two branches land in one cycle at " + instruction.getAddress());
			}
		}
	}

	/**
	 * The instruction's view: register reads see the cycle's starting state and the
	 * instruction's own earlier writes; register writes are kept for their phase; memory goes
	 * to the state; unique space is private.
	 */
	private final class Overlay implements PcodeExecutorState<byte[]> {
		/** Every register write in order, each landing at its own phase. */
		final List<Write> writes = new ArrayList<>();
		/** The latest write to each byte: what the instruction itself reads back. */
		final Map<Long, Byte> latest = new HashMap<>();
		/** Status event bits by register offset, ORed in when they land. */
		final Map<Long, byte[]> events = new LinkedHashMap<>();
		final BytesPcodeExecutorState unique = new BytesPcodeExecutorState(language, PcodeStateCallbacks.NONE);
		/** Register bytes read as of an earlier cycle, for an instruction that reads late. */
		final Map<Long, Byte> inputs;
		/** What the p-code through op {@code guard}, the predicate guard, reads instead. */
		final Map<Long, Byte> predicate;
		final int guard;
		int op;

		Overlay(Map<Long, Byte> inputs, Map<Long, Byte> predicate, int guard) {
			this.inputs = inputs;
			this.predicate = predicate;
			this.guard = guard;
		}
		PcodeOp current;

		private long offset(byte[] offset) { return arithmetic.toLong(offset, Purpose.OTHER); }

		@Override public Language getLanguage() { return language; }
		@Override public PcodeArithmetic<byte[]> getArithmetic() { return arithmetic; }
		@Override public Stream<PcodeExecutorStatePiece<?, ?>> streamPieces() { return Stream.of(this); }
		@Override public PcodeExecutorState<byte[]> fork(PcodeStateCallbacks callbacks) { throw new UnsupportedOperationException(); }
		@Override public Map<Register, byte[]> getRegisterValues() { return state.getRegisterValues(); }
		@Override public MemBuffer getConcreteBuffer(Address address, Purpose purpose) { return state.getConcreteBuffer(address, purpose); }
		@Override public void clear() { throw new UnsupportedOperationException(); }

		@Override
		public void setVar(AddressSpace space, byte[] offset, int size, boolean quantize, byte[] value) {
			setVarInternal(space, offset, size, value);
		}

		@Override
		public void setVarInternal(AddressSpace space, byte[] offset, int size, byte[] value) {
			if (space.isUniqueSpace()) {
				unique.setVarInternal(space, offset, size, value);
			}
			else if (space.isRegisterSpace()) {
				long at = offset(offset);
				var output = current == null ? null : current.getOutput();
				for (int k = 0; k < size; k++) {
					writes.add(new Write(at + k, value[k], op, output == null ? at : output.getOffset(),
						output == null ? size : output.getSize()));
					latest.put(at + k, value[k]);
				}
			}
			else {
				state.setVar(space, offset, size, false, value);
			}
		}

		@Override
		public byte[] getVar(AddressSpace space, byte[] offset, int size, boolean quantize, Reason reason) {
			return getVarInternal(space, offset, size, reason);
		}

		@Override
		public byte[] getVarInternal(AddressSpace space, byte[] offset, int size, Reason reason) {
			if (space.isUniqueSpace()) return unique.getVarInternal(space, offset, size, reason);
			if (!space.isRegisterSpace()) return state.getVar(space, offset, size, false, reason);
			long at = offset(offset);
			byte[] value = state.getVar(space, at, size, false, reason).clone();
			for (int k = 0; k < size; k++) {
				Byte input = (op <= guard ? predicate : inputs).get(at + k);
				if (input != null) value[k] = input;
				Byte written = latest.get(at + k);
				if (written != null) value[k] = written;
			}
			return value;
		}
	}
}

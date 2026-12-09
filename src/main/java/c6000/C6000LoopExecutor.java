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

import java.util.ArrayList;
import java.util.List;

import c6000.C6000LoopBuffer.Cycle;
import c6000.C6000LoopBuffer.Operation;
import c6000.C6000LoopBuffer.Origin;
import c6000.C6000LoopBuffer.ReplayResult;
import ghidra.pcode.exec.PcodeArithmetic.Purpose;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;

/**
 * Executes a software-pipelined loop on a concrete p-code state, cycle by cycle.
 *
 * <p>{@link C6000LoopBuffer} supplies the schedule: which source and buffered instructions
 * issue in each cycle, with SPMASK, idle cycles and the post-body fetch window. Each
 * cycle's instructions execute through {@link C6000PacketCycles}, so they read their
 * operands before any of them writes, and each register write lands at its
 * {@link C6000InstructionTiming} phase. Program packets after SPKERNEL are fetched in the
 * window the schedule opens and overlaid on the epilog (SPRUFE8B 7.9.4). Execution stops
 * when a branch issued by those packets lands, which idles the buffer (7.14), or at the
 * cycle limit. Writes still in flight then complete, as they would before the target's
 * first read.
 *
 * <p>Not modelled: interrupts during the loop, a predicated SPLOOP or SPLOOPD, SPKERNELR
 * and SPMASKR reload, the four-cycle delay with which the loop counter observes an MVC to
 * ILC, and the double-precision operations whose operands are read after E1.
 */
public final class C6000LoopExecutor {
	public enum Stop { BRANCH, CYCLE_LIMIT }

	/** Where execution stopped, after how many cycles counted from the SPLOOP packet. */
	public static final class Result {
		public final int cycles;
		public final Stop stop;
		/** The branch target that ended execution, or null at the cycle limit. */
		public final Address target;
		public final ReplayResult replay;

		private Result(int cycles, Stop stop, Address target, ReplayResult replay) {
			this.cycles = cycles;
			this.stop = stop;
			this.target = target;
			this.replay = replay;
		}
	}

	private static final class Landed extends RuntimeException {
		Landed() { super(null, null, false, false); }
	}

	private final Program program;
	private final Listing listing;
	private final C6000PacketCycles cycles;
	private final Register ilc;
	private Address cursor;
	private int programIdle;
	private boolean programFetch;

	private ReplayResult replay;

	/** Where program fetch resumes after a loop that no branch ended. */
	record Continuation(boolean landed, Address cursor, int idle) { }

	private C6000LoopExecutor(Program program, C6000PacketCycles cycles) {
		this.program = program;
		this.listing = program.getListing();
		this.cycles = cycles;
		this.ilc = program.getRegister("ILC");
	}

	/**
	 * Run the loop at {@code sploop} on {@code cycles} until its replay completes or a branch
	 * lands. The caller fetches from the continuation's cursor once its idle cycles pass.
	 */
	static Continuation enter(Program program, C6000PacketCycles cycles, Address sploop,
			int maxCycles) throws MemoryAccessException {
		var executor = new C6000LoopExecutor(program, cycles);
		boolean landed = executor.loop(sploop, maxCycles);
		return new Continuation(landed, executor.cursor, executor.programIdle);
	}

	/**
	 * Execute the loop whose SPLOOP, SPLOOPD or SPLOOPW instruction is at {@code sploop}, starting
	 * with that instruction's execute packet. The loop and the code after it must be
	 * disassembled. ILC holds the count for a counted loop when its execute packet has
	 * finished, so an SPLOOPD may load it in parallel.
	 */
	public static Result execute(Program program, PcodeExecutorState<byte[]> state,
			Address sploop, int maxCycles) throws MemoryAccessException {
		return new C6000LoopExecutor(program, new C6000PacketCycles(program, state)).run(sploop, maxCycles);
	}

	private Result run(Address at, int maxCycles) throws MemoryAccessException {
		if (loop(at, maxCycles)) {
			cycles.drain();
			return new Result(cycles.now(), Stop.BRANCH, cycles.landingTarget(), replay);
		}
		while (cycles.now() < maxCycles) {
			if (cycles.landing()) {
				cycles.drain();
				return new Result(cycles.now(), Stop.BRANCH, cycles.landingTarget(), replay);
			}
			var packet = programPacket();
			cycles.issue(packet, false, cursor);
			cycles.endCycle();
		}
		cycles.drain();
		return new Result(cycles.now(), Stop.CYCLE_LIMIT, null, replay);
	}

	/** Run the loop; true when a branch lands before the replay completes. */
	private boolean loop(Address at, int maxCycles) throws MemoryAccessException {
		Instruction start = listing.getInstructionAt(at);
		if (start == null || !C6000InstructionTiming.baseMnemonic(start).startsWith("SPLOOP")) {
			throw new IllegalArgumentException("no SPLOOP instruction at " + at);
		}
		Instruction kernel = kernel(start);
		C6000LoopBuffer buffer = C6000LoopBuffer.fromProgram(program, start, kernel);
		int word = program.getMemory().getInt(at);
		int creg = start.getLength() == 4 ? word >>> 29 : 0;
		boolean negate = start.getLength() == 4 && ((word >>> 28) & 1) != 0;
		if (start.getLength() != 4 && start.getMnemonicString().startsWith("[")) {
			throw new UnsupportedOperationException("predicated compact SPLOOPD at " + at);
		}
		if (buffer.kind() != C6000LoopBuffer.Kind.SPLOOPW && creg != 0) {
			throw new UnsupportedOperationException("predicated " + buffer.kind() + " at " + at);
		}

		// The SPLOOP packet: its other members execute once, in that cycle.
		List<Instruction> first = packet(start);
		first.remove(start);
		cycles.issue(first, false);
		cycles.endCycle();
		long initialIlc = value(ilc);
		cursor = after(packet(kernel));

		try {
			int budget = maxCycles - cycles.now();
			if (buffer.kind() == C6000LoopBuffer.Kind.SPLOOPW) {
				Register predicate = predicate(creg);
				replay = buffer.replayWhileDetailed(initialIlc, budget, this::cycle,
					() -> (value(predicate) != 0) != negate);
			}
			else {
				replay = buffer.replayCountedDetailed(initialIlc, budget, this::cycle);
			}
		}
		catch (Landed landed) {
			return true;
		}
		if (replay.outcome != C6000LoopBuffer.Outcome.COMPLETE) {
			throw new IllegalStateException("loop ended by " + replay.outcome);
		}
		programFetch = replay.firstPostBodyCycle >= 0;
		return false;
	}

	private void cycle(Cycle cycle) {
		if (cycles.landing()) throw new Landed();
		List<Operation> operations = cycle.operations;
		if (cycle.postBodyFetchEnabled) {
			programFetch = true;
			try {
				operations = cycle.overlayPostBody(programPacket());
			}
			catch (MemoryAccessException e) {
				throw new IllegalStateException(e);
			}
		}
		List<Instruction> fetched = new ArrayList<>();
		List<Instruction> buffered = new ArrayList<>();
		for (Operation operation : operations) {
			if (operation.idleOnly) continue;
			(operation.origin == Origin.BUFFER ? buffered : fetched).add(operation.instruction);
		}
		cycles.issue(fetched, false, cursor);
		cycles.issue(buffered, true);
		cycles.endCycle();
		cycles.set(ilc, cycle.ilcAfter);
	}

	/** The next program execute packet, or none while an earlier one's NOP cycles remain. */
	private List<Instruction> programPacket() throws MemoryAccessException {
		if (programIdle > 0) {
			programIdle--;
			return List.of();
		}
		if (!programFetch) return List.of();
		Instruction head = listing.getInstructionAt(cursor);
		while (head != null && head.getMnemonicString().equals("CPKT")) {
			head = listing.getInstructionAfter(head.getMinAddress());
		}
		if (head == null) throw new IllegalArgumentException("no instruction at " + cursor);
		List<Instruction> packet = packet(head);
		programIdle = C6000PacketExecutor.span(program, packet) - 1;
		cursor = after(packet);
		return packet;
	}

	private List<Instruction> packet(Instruction head) throws MemoryAccessException {
		List<Instruction> packet = new ArrayList<>();
		Instruction cursor = head;
		while (true) {
			packet.add(cursor);
			if (packet.size() > 8) throw new IllegalArgumentException("oversized execute packet at " + head.getAddress());
			if (!C6000ExecutionPackets.parallelWithNext(program, cursor)) return packet;
			cursor = listing.getInstructionAfter(cursor.getMinAddress());
			while (cursor != null && cursor.getMnemonicString().equals("CPKT")) {
				cursor = listing.getInstructionAfter(cursor.getMinAddress());
			}
			if (cursor == null) throw new IllegalArgumentException("incomplete execute packet at " + head.getAddress());
		}
	}

	private static Address after(List<Instruction> packet) {
		return packet.get(packet.size() - 1).getMaxAddress().next();
	}

	private Instruction kernel(Instruction start) {
		Instruction cursor = listing.getInstructionAfter(start.getMinAddress());
		while (cursor != null && cursor.getMinAddress().subtract(start.getMinAddress()) <= 1024) {
			if (C6000InstructionTiming.baseMnemonic(cursor).startsWith("SPKERNEL")) return cursor;
			cursor = listing.getInstructionAfter(cursor.getMinAddress());
		}
		throw new IllegalArgumentException("no SPKERNEL after " + start.getAddress());
	}

	/** SPRUFE8B Table 3-2: the creg field's predicate register. */
	private Register predicate(int creg) {
		String name = switch (creg) {
			case 1 -> "B0";
			case 2 -> "B1";
			case 3 -> "B2";
			case 4 -> "A1";
			case 5 -> "A2";
			case 6 -> "A0";
			default -> throw new IllegalArgumentException("no predicate register for creg " + creg);
		};
		return program.getRegister(name);
	}

	private long value(Register register) {
		var state = cycles.state();
		return state.getArithmetic().toLong(state.getVar(register, Reason.INSPECT), Purpose.INSPECT);
	}
}

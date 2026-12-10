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
import java.util.Set;
import java.util.function.Predicate;

import ghidra.pcode.exec.PcodeArithmetic.Purpose;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;

/**
 * Executes C6000 code on a concrete p-code state one execute packet per cycle.
 *
 * <p>The executor fetches the execute packet at its program counter, skipping fetch-packet
 * headers, and issues it through {@link C6000PacketCycles}: the packet's instructions read the
 * state as the cycle began, and each register write lands at its {@link C6000InstructionTiming}
 * phase. NOP, BNOP, ADDKPC, CALLP and protected loads add idle cycles; a branch lands after
 * its five delay slots and cuts the idle cycles still left (SPRUFE8B 3.5, 4.2). An execute
 * packet that starts with SPLOOP, SPLOOPD or SPLOOPW runs through {@link C6000LoopExecutor}.
 * Instructions are decoded from memory, so straight-line code need not be disassembled; a
 * loop must be, because the loop buffer schedule is built from the listing.
 *
 * <p>Maskable interrupts are taken by the caller between runs: {@link #interruptible()} says
 * whether one may be taken before the next packet, and {@link #interrupt(int, Address)} enters
 * it. Not modelled: interrupt detection (IFR, IER and GIE are the caller's to check),
 * interrupts within a software loop, NMI, exceptions, and what {@link C6000LoopExecutor}
 * leaves out.
 */
public final class C6000PacketExecutor {
	public enum Stop { STOP_ADDRESS, IDLE, CYCLE_LIMIT }

	/** Where execution stopped. Writes still in flight have landed. */
	public static final class Result {
		/** Cycles executed, counted from the entry packet. */
		public final int cycles;
		public final Stop stop;
		/** The next packet to fetch: the stop address, or the packet after an IDLE. */
		public final Address pc;

		private Result(int cycles, Stop stop, Address pc) {
			this.cycles = cycles;
			this.stop = stop;
			this.pc = pc;
		}
	}

	private final Program program;
	private final PcodeExecutorState<byte[]> state;
	private final C6000PacketCycles cycles;

	public C6000PacketExecutor(Program program, PcodeExecutorState<byte[]> state) {
		this.program = program;
		this.state = state;
		this.cycles = new C6000PacketCycles(program, state);
	}

	/**
	 * Execute from {@code entry} until the program counter reaches one of {@code stops}, an IDLE
	 * issues, or {@code maxCycles} cycles have passed.
	 */
	public Result run(Address entry, Set<Address> stops, int maxCycles) throws MemoryAccessException {
		return run(entry, stops::contains, maxCycles);
	}

	/**
	 * Execute from {@code entry} until {@code stop} accepts the address of the next packet to
	 * fetch, an IDLE issues, or {@code maxCycles} cycles have passed. The entry packet itself is
	 * always executed.
	 */
	public Result run(Address entry, Predicate<Address> stop, int maxCycles) throws MemoryAccessException {
		Address pc = entry;
		int idle = 0;
		while (true) {
			if (cycles.landing()) {
				pc = cycles.takeLanding();
				idle = 0;
			}
			if (idle == 0 && cycles.now() > 0 && stop.test(pc)) return stop(Stop.STOP_ADDRESS, pc);
			if (cycles.now() >= maxCycles) return stop(Stop.CYCLE_LIMIT, pc);
			if (idle > 0) {
				idle--;
				cycles.endCycle();
				continue;
			}
			List<Instruction> packet = new ArrayList<>();
			Address next = fetch(pc, packet);
			if (C6000InstructionTiming.baseMnemonic(packet.get(0)).startsWith("SPLOOP")) {
				var after = C6000LoopExecutor.enter(program, cycles, packet.get(0).getAddress(), maxCycles);
				if (!after.landed()) {
					pc = after.cursor();
					idle = after.idle();
				}
				continue;
			}
			cycles.issue(packet, false, next);
			cycles.endCycle();
			pc = next;
			if (cycles.takeIdle()) return stop(Stop.IDLE, pc);
			idle = span(program, packet) - 1;
		}
	}

	/**
	 * Whether a maskable interrupt may be taken before the next packet: no branch is in flight.
	 * The execute packets in the delay slots of a branch cannot be interrupted, whether or not
	 * it is taken (SPRUFE8B 3.5, branch notes; 5.4.2).
	 */
	public boolean interruptible() {
		return !cycles.branchPending();
	}

	/**
	 * Take maskable interrupt {@code n} in place of the packet at {@code next}, the pc of the
	 * last {@link Result}, as SPRUFE8B 5.4.4 and Table 5-3 describe: IRP = {@code next}; PGIE =
	 * GIE and GIE = 0; ITSR = TSR, then TSR's GIE, SGIE, XEN, CXM and EXC are cleared and INT is
	 * set; IFR bit n is cleared. Returns the interrupt service fetch packet, ISTB + 32n, to pass
	 * to the next {@link #run}.
	 *
	 * @throws IllegalStateException if a branch is in flight ({@link #interruptible()} is false)
	 */
	public Address interrupt(int n, Address next) {
		if (n < 4 || n > 15) throw new IllegalArgumentException("maskable interrupts are 4 to 15: " + n);
		if (!interruptible()) throw new IllegalStateException("interrupt in the delay slots of a branch");
		long csr = get("CSR"), tsr = get("TSR");
		set("IRP", next.getOffset());
		set("CSR", (csr & ~3L) | (csr & 1) << 1);
		set("ITSR", tsr);
		set("TSR", (tsr & ~0x4cbL) | 0x200);
		set("IFR", get("IFR") & ~(1L << n));
		return program.getAddressFactory().getDefaultAddressSpace().getAddress((get("ISTP") & ~0x3ffL) + 32L * n);
	}

	private long get(String register) {
		return state.getArithmetic().toLong(state.getVar(program.getRegister(register), Reason.INSPECT),
			Purpose.INSPECT);
	}

	private void set(String register, long value) {
		var r = program.getRegister(register);
		state.setVar(r, state.getArithmetic().fromConst(value, r.getMinimumByteSize()));
	}

	private Result stop(Stop stop, Address pc) {
		cycles.drain();
		return new Result(cycles.now(), stop, pc);
	}

	/** Decode the execute packet at {@code pc} into {@code packet}; return the address after it. */
	private Address fetch(Address pc, List<Instruction> packet) throws MemoryAccessException {
		Instruction instruction = C6000PacketCycles.decode(program, pc);
		while (instruction.getMnemonicString().equals("CPKT")) {
			instruction = C6000PacketCycles.decode(program, after(instruction));
		}
		while (true) {
			packet.add(instruction);
			if (packet.size() > 8) throw new IllegalArgumentException("oversized execute packet at " + pc);
			Address next = after(instruction);
			if (!C6000ExecutionPackets.parallelWithNext(program, instruction)) return next;
			instruction = C6000PacketCycles.decode(program, next);
		}
	}

	/** The next instruction's address, past a fetch-packet header. */
	private Address after(Instruction instruction) throws MemoryAccessException {
		Address next = instruction.getMaxAddress().next();
		if ((next.getOffset() & 31) == 28 && program.getMemory().contains(next.add(3)) &&
				(program.getMemory().getInt(next) >>> 28) == 0xe) {
			next = next.add(4);
		}
		return next;
	}

	/**
	 * Cycles an execute packet takes before the next one issues: its longest NOP, BNOP or ADDKPC
	 * count plus the issue cycle, six for CALLP, five for a protected load (SPRUFE8B 3.10.2.2).
	 */
	static int span(Program program, List<Instruction> packet) throws MemoryAccessException {
		int span = 1;
		for (Instruction instruction : packet) {
			String name = C6000InstructionTiming.baseMnemonic(instruction);
			if (name.equals("NOP") && instruction.getScalar(0) != null) {
				span = Math.max(span, (int) instruction.getScalar(0).getValue());
			}
			if (name.equals("BNOP")) span = Math.max(span, 1 + C6000ExecutionPackets.bnopCount(program, instruction));
			if (name.equals("ADDKPC") && instruction.getScalar(2) != null) {
				span = Math.max(span, 1 + (int) instruction.getScalar(2).getValue());
			}
			if (name.equals("CALLP")) span = Math.max(span, 6);
			if (C6000InstructionTiming.isLoad(name) && C6000ExecutionPackets.protectedLoad(program, instruction)) {
				span = Math.max(span, 5);
			}
		}
		return span;
	}
}

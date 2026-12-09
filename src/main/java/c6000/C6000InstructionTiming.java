// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.OptionalInt;
import java.util.Set;

import ghidra.program.model.listing.Instruction;

/**
 * Per-instruction pipeline timing used by the exact packet schedules (SPRUFE8B chapter 4).
 *
 * <p>Phases count execute cycles from issue: phase 1 is E1, so a result with latency
 * <i>n</i> becomes visible to a packet issued <i>n</i> cycles later. The values are the
 * contracts {@link C6000PipelineCompiler} schedules; anything that executes C6000 p-code
 * with packet timing can use the same table. An instruction without a contract has no
 * latency here, and the compiler refuses it.
 */
public final class C6000InstructionTiming {
	private C6000InstructionTiming() {
	}

	// SPRUFE8B ANDN pp.145-146: .L/.S/.D read both inputs and write dst in E1.
	// SPRUFE8B PACK2 pp.397-398 / PACKL4 pp.407-408: E1 source reads and dst write.
	// SPRUFE8B ADDU pp.135-136, SUBC pp.539-540, SUBU pp.546-547, RCPSP pp.411-412, RSQRSP
	// pp.420-421; SSHL p.493, SHR2 p.453, CMPEQ2 p.179, PACKHL2 p.403 (SPRUFE8B 4.2.1):
	// single-cycle.
	private static final Set<String> SINGLE = Set.of("ADD", "ADDK", "ADDAW", "ADDAD", "ADDAH",
		"ADDAB", "SUBAW", "SUBAH", "SUBAB", "SUB", "AND", "ANDN", "OR", "XOR", "NOT", "MV", "MVK",
		"MVKH", "MVKL", "MVKLH", "SHL", "SHR", "SHRU", "EXT", "EXTU", "SET", "CLR", "CMPEQ",
		"CMPGT", "CMPLT", "CMPEQSP", "CMPGTSP", "CMPLTSP", "CMPGTU", "CMPLTU", "ZERO", "NEG", "ABS",
		"NORM", "LMBD", "ABSSP", "DINT", "RINT", "PACK2", "PACKL4", "ADDU", "SUBU", "SUBC", "RCPSP",
		"RSQRSP", "SSHL", "SHR2", "CMPEQ2", "PACKHL2");

	// SPRUFE8B MPYH..MPYLUHS pp.320-350: Multiply (16 x 16), E1 reads, dst in E2.
	private static final Set<String> MULTIPLY16 = Set.of("MPY", "MPYSU", "MPYU", "MPYUS", "MPYH",
		"MPYHU", "MPYHUS", "MPYHSU", "MPYHL", "MPYHLU", "MPYHULS", "MPYHSLU", "MPYLH", "MPYLHU",
		"MPYLUHS", "MPYLSHU");

	// SPRUFE8B MPYLI pp.344--345: E1 reads, simultaneous pair write E4, .M use E1.
	// SPRUFE8B INTSPU p.278: four-cycle, dst in E4; MPY32, MPY32SU, MPY32U and MPY32US
	// pp.369-373, DOTP2 p.235 and DOTPU4 p.252 likewise (SPRUFE8B 4.2.8).
	private static final Set<String> FOUR_CYCLE = Set.of("MPYLI", "ADDSP", "SUBSP", "MPYSP",
		"MVD", "DPSP", "DPINT", "DPTRUNC", "INTSP", "INTSPU", "SPINT", "SPTRUNC", "MPY32",
		"MPY32U", "MPY32SU", "MPY32US", "DOTP2", "DOTPU4");

	// SPRUFE8B ROTL pipeline, pp.414--415: both sources in E1, dst in E2.
	private static final Set<String> TWO_CYCLE = Set.of("ROTL", "SPDP", "ABSDP", "RCPDP",
		"RSQRDP", "CMPEQDP", "CMPLTDP", "CMPGTDP");

	private static final Set<String> CONTROL = Set.of("NOP", "B", "BNOP", "BDEC", "BPOS",
		"CALLP", "ADDKPC", "SPLOOP", "SPLOOPD", "SPLOOPW", "SPMASK", "SPKERNEL");

	private static final Set<String> LOOP_BUFFER = Set.of("SPLOOP", "SPLOOPD", "SPLOOPW",
		"SPMASK", "SPKERNEL");

	// Control registers whose MVC write has an ordinary E1 contract.
	private static final Set<String> MVC_ORDINARY = Set.of("AMR", "CSR", "FADCR", "FAUCR",
		"FMCR", "ILC", "RILC", "TSR");

	// DP results written as a pair: the low word lands one phase before the high word.
	private static final Set<String> SPLIT_PAIR = Set.of("SPDP", "ABSDP", "RCPDP", "RSQRDP",
		"ADDDP", "SUBDP", "MPYSPDP", "INTDP", "INTDPU", "MPYSP2DP", "MPYDP");

	/**
	 * The mnemonic without predicate, compact marker or unit suffix: {@code [!A2]B.S2}
	 * and {@code _NOP} become {@code B} and {@code NOP}.
	 */
	public static String baseMnemonic(Instruction instruction) {
		return baseMnemonic(instruction.getMnemonicString());
	}

	/** {@link #baseMnemonic(Instruction)} for a mnemonic string. */
	public static String baseMnemonic(String mnemonic) {
		String n = mnemonic.trim();
		int j = n.indexOf(']');
		if (n.startsWith("[") && j >= 0) n = n.substring(j + 1).trim();
		if (n.startsWith("_")) n = n.substring(1).trim();
		int dot = n.indexOf('.');
		return dot < 0 ? n : n.substring(0, dot);
	}

	/** A load: memory read in E3, data in E5 (SPRUFE8B 4.2.4). */
	public static boolean isLoad(String base) {
		return base.startsWith("LD");
	}

	/** A store: memory write in E3 (SPRUFE8B 4.2.5). */
	public static boolean isStore(String base) {
		return base.startsWith("ST");
	}

	/** An ordinary single-cycle operation (SPRUFE8B 4.2.1). */
	public static boolean isSingleCycle(String base) {
		return SINGLE.contains(base);
	}

	/** A loop-buffer control instruction, scheduled without raw p-code (SPRUFE8B chapter 7). */
	public static boolean isLoopBufferControl(String base) {
		return LOOP_BUFFER.contains(base);
	}

	/** Whether MVC to or from this control register has an ordinary E1 contract. */
	public static boolean isOrdinaryMvcControlRegister(String register) {
		return MVC_ORDINARY.contains(register);
	}

	/**
	 * Cycles from issue until the result is visible: 0 for a fetch-packet header, 1 for a
	 * single-cycle operation, 5 for a load, and so on. MVC is 1 here; its ILC/RILC loop
	 * counter interface observes the write four cycles later (SPRUFE8B 7.4.3--4). Empty when
	 * the instruction has no contract.
	 */
	public static OptionalInt latency(String base) {
		if (base.equals("CPKT")) return OptionalInt.of(0);
		if (isLoad(base)) return OptionalInt.of(5);
		if (isStore(base)) return OptionalInt.of(3);
		if (FOUR_CYCLE.contains(base)) return OptionalInt.of(4);
		if (MULTIPLY16.contains(base) || TWO_CYCLE.contains(base)) return OptionalInt.of(2);
		if (Set.of("ADDDP", "SUBDP", "MPYSPDP").contains(base)) return OptionalInt.of(7);
		if (Set.of("INTDP", "INTDPU", "MPYSP2DP").contains(base)) return OptionalInt.of(5);
		if (base.equals("MPYDP")) return OptionalInt.of(10);
		if (base.equals("MVC")) return OptionalInt.of(1);
		// SPRUFE8B SAT p.437, Table 2-9 (CSR.SAT), 2.9.13 (SSR): E1 read and dst write,
		// saturation flags one cycle later.
		if (base.equals("SAT")) return OptionalInt.of(2);
		if (SINGLE.contains(base) || CONTROL.contains(base)) return OptionalInt.of(1);
		return OptionalInt.empty();
	}

	/**
	 * The phase of a floating-point result that does not land at {@link #latency}: the low
	 * word of a DP pair, whose high word lands one phase later. Empty for every other
	 * instruction.
	 */
	public static OptionalInt resultPhase(String base) {
		if (Set.of("SPDP", "ABSDP", "RCPDP", "RSQRDP").contains(base)) return OptionalInt.of(1);
		if (Set.of("ADDDP", "SUBDP", "MPYSPDP").contains(base)) return OptionalInt.of(6);
		if (Set.of("INTDP", "INTDPU", "MPYSP2DP").contains(base)) return OptionalInt.of(4);
		if (base.equals("MPYDP")) return OptionalInt.of(9);
		return OptionalInt.empty();
	}

	/** Whether a register-pair result is written as two words one phase apart. */
	public static boolean splitsPairWrite(String base) {
		return SPLIT_PAIR.contains(base);
	}

	/**
	 * Cycles the instruction keeps its functional unit: 2 for ADDDP, SUBDP, the DP compares
	 * and MPYSP2DP, 3 for MPYSPDP, 4 for MPYDP, 1 otherwise (SPRUFE8B 4.2.7--4.2.16).
	 */
	public static int unitOccupancy(String base) {
		if (Set.of("ADDDP", "SUBDP", "CMPEQDP", "CMPLTDP", "CMPGTDP", "MPYSP2DP").contains(base))
			return 2;
		if (base.equals("MPYDP")) return 4;
		if (base.equals("MPYSPDP")) return 3;
		return 1;
	}
}

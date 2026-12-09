// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.List;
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
		"RSQRSP", "SSHL", "SHR2", "CMPEQ2", "PACKHL2",
		// SPRUFE8B, each "Instruction Type Single-cycle, Delay Slots 0": ABS2 p.103, ADD2 p.137,
		// ADD4 p.140, ADDSUB p.132, ADDSUB2 p.133, CMPEQ4 p.181, CMPGT2 p.191, CMPGTU4 p.199,
		// DMV p.234, DPACKX2 p.256, MAX2 p.306, MAXU4 p.309, MIN2 p.311, MINU4 p.314, PACKH2
		// p.399, PACKH4 p.401, PACKLH2 p.405, RPACK2 p.416, SADD p.422, SADD2 p.425, SADDSUB2
		// p.429, SADDUS2 p.433, SADDU4 p.435, SHLMB p.449, SHRMB p.455, SHRU2 p.459, SPACK2
		// p.472, SPACKU4 p.474, SSUB p.499, SSUB2 p.502, SUBABS4 p.534, SUB2 p.548, SUB4 p.551,
		// SWAP4 p.555, UNPKHU4 p.559, UNPKLU4 p.561.
		"ABS2", "ADD2", "ADD4", "ADDSUB", "ADDSUB2", "CMPEQ4", "CMPGT2", "CMPGTU4", "DMV",
		"DPACKX2", "MAX2", "MAXU4", "MIN2", "MINU4", "PACKH2", "PACKH4", "PACKLH2", "RPACK2",
		"SADD", "SADD2", "SADDSUB2", "SADDUS2", "SADDU4", "SHLMB", "SHRMB", "SHRU2", "SPACK2",
		"SPACKU4", "SSUB", "SSUB2", "SUBABS4", "SUB2", "SUB4", "SWAP4", "UNPKHU4", "UNPKLU4");

	// SPRUFE8B MPYH..MPYLUHS pp.320-350: Multiply (16 x 16), E1 reads, dst in E2.
	private static final Set<String> MULTIPLY16 = Set.of("MPY", "MPYSU", "MPYU", "MPYUS", "MPYH",
		"MPYHU", "MPYHUS", "MPYHSU", "MPYHL", "MPYHLU", "MPYHULS", "MPYHSLU", "MPYLH", "MPYLHU",
		"MPYLUHS", "MPYLSHU",
		// SPRUFE8B SMPY p.461, SMPYH p.463, SMPYHL p.464, SMPYLH p.466: "Single-cycle (16 x 16)",
		// one delay slot.
		"SMPY", "SMPYH", "SMPYHL", "SMPYLH");

	// SPRUFE8B MPYLI pp.344--345: E1 reads, simultaneous pair write E4, .M use E1.
	// SPRUFE8B INTSPU p.278: four-cycle, dst in E4; MPY32, MPY32SU, MPY32U and MPY32US
	// pp.369-373, DOTP2 p.235 and DOTPU4 p.252 likewise (SPRUFE8B 4.2.8).
	private static final Set<String> FOUR_CYCLE = Set.of("MPYLI", "ADDSP", "SUBSP", "MPYSP",
		"MVD", "DPSP", "DPINT", "DPTRUNC", "INTSP", "INTSPU", "SPINT", "SPTRUNC", "MPY32",
		"MPY32U", "MPY32SU", "MPY32US", "DOTP2", "DOTPU4",
		// SPRUFE8B, each "Four-cycle, Delay Slots 3": CMPYR p.217, CMPYR1 p.219, DDOTP4 p.221,
		// DDOTPH2R p.225, DOTPN2 p.238, DOTPNRSU2 p.240, DOTPRSU2 p.244, DOTPSU4 p.249, GMPY4
		// p.272, MPYHI p.322, MPYHIR p.324, MPYLIR p.346, MPYSU4 p.357, MPYU4 p.360, MPY2 p.365,
		// MPY2IR p.367, SMPY2 p.468, SMPY32 p.470.
		"CMPYR", "CMPYR1", "DDOTP4", "DDOTPH2R", "DOTPN2", "DOTPNRSU2", "DOTPRSU2", "DOTPSU4",
		"GMPY4", "MPYHI", "MPYHIR", "MPYLIR", "MPYSU4", "MPYU4", "MPY2", "MPY2IR", "SMPY2",
		"SMPY32");

	// SPRUFE8B ROTL pipeline, pp.414--415: both sources in E1, dst in E2.
	private static final Set<String> TWO_CYCLE = Set.of("ROTL", "SPDP", "ABSDP", "RCPDP",
		"RSQRDP", "CMPEQDP", "CMPLTDP", "CMPGTDP",
		// SPRUFE8B, each "Two-cycle, Delay Slots 1": AVG2 p.147, AVGU4 p.149, BITC4 p.161, BITR
		// p.163, DEAL p.231, SHFL p.443, SSHVL p.495, SSHVR p.497, XPND2 p.568, XPND4 p.570.
		"AVG2", "AVGU4", "BITC4", "BITR", "DEAL", "SHFL", "SSHVL", "SSHVR", "XPND2", "XPND4");

	// SPRUFE8B: "If a saturate occurs, the SAT bit in CSR is set one cycle after dst is
	// written" (SAT p.437, SADD p.422, SSHL p.493, SSUB p.499, SMPY p.461, SMPYH p.463, SMPYHL
	// p.464, SMPYLH p.466, SSHVL p.495, SSHVR p.497); SMPY32 p.470, CMPYR p.217, CMPYR1 p.219,
	// DDOTPH2R p.225 and MPY2IR p.367 write SSR.M1/M2 the same cycle.
	private static final Set<String> LATE_SATURATION = Set.of("SAT", "SADD", "SSHL", "SSUB", "SMPY",
		"SMPYH", "SMPYHL", "SMPYLH", "SSHVL", "SSHVR", "SMPY32", "CMPYR", "CMPYR1", "DDOTPH2R",
		"MPY2IR");

	private static final Set<String> CONTROL = Set.of("NOP", "B", "BNOP", "BDEC", "BPOS",
		"CALLP", "ADDKPC", "SPLOOP", "SPLOOPD", "SPLOOPW", "SPMASK", "SPKERNEL");

	private static final Set<String> LOOP_BUFFER = Set.of("SPLOOP", "SPLOOPD", "SPLOOPW",
		"SPMASK", "SPKERNEL");

	// Control registers whose MVC write has an ordinary E1 contract.
	private static final Set<String> MVC_ORDINARY = Set.of("AMR", "CSR", "FADCR", "FAUCR",
		"FMCR", "ILC", "RILC", "TSR");

	// DP results written as a pair: the low word lands one phase before the high word.
	private static final Set<String> SPLIT_PAIR = Set.of("SPDP", "ABSDP", "RCPDP", "RSQRDP",
		"ADDDP", "SUBDP", "MPYSPDP", "INTDP", "INTDPU", "MPYSP2DP", "MPYDP", "MPYID");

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
		// SPRUFE8B SAT p.437, Table 2-9 (CSR.SAT), 2.9.13 (SSR): saturation flags land one
		// cycle after dst; the latency counts them.
		if (base.equals("SAT")) return OptionalInt.of(2);
		if (LATE_SATURATION.contains(base)) {
			var result = dstLatency(base);
			return result.isEmpty() ? result : OptionalInt.of(result.getAsInt() + 1);
		}
		return dstLatency(base);
	}

	/** Cycles until dst is written, saturation flags aside. */
	private static OptionalInt dstLatency(String base) {
		if (FOUR_CYCLE.contains(base)) return OptionalInt.of(4);
		if (MULTIPLY16.contains(base) || TWO_CYCLE.contains(base)) return OptionalInt.of(2);
		if (Set.of("ADDDP", "SUBDP", "MPYSPDP").contains(base)) return OptionalInt.of(7);
		if (Set.of("INTDP", "INTDPU", "MPYSP2DP").contains(base)) return OptionalInt.of(5);
		if (base.equals("MPYDP") || base.equals("MPYID")) return OptionalInt.of(10);
		// SPRUFE8B MPYI p.334: dst in E9.
		if (base.equals("MPYI")) return OptionalInt.of(9);
		if (base.equals("MVC")) return OptionalInt.of(1);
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
		if (base.equals("MPYDP") || base.equals("MPYID")) return OptionalInt.of(9);
		return OptionalInt.empty();
	}

	/**
	 * Whether the instruction raises CSR.SAT (and SSR) one cycle after it writes dst: dst
	 * lands at {@link #latency} - 1 and the flags at {@link #latency}.
	 */
	public static boolean raisesSaturationLate(String base) {
		return LATE_SATURATION.contains(base);
	}

	/**
	 * A source word an instruction reads after E1: operand {@code operand}'s low or high word
	 * (the register itself when it is not a pair), sampled in the phases whose bits are set
	 * ({@code 1 << (phase - 1)}).
	 */
	public record OperandRead(int operand, boolean high, int phases) { }

	/**
	 * The source words the instruction reads after E1, with their phases; every other source
	 * word, and the predicate, is read in E1 (SPRUFE8B ADDDP p.125, SUBDP p.541, CMPEQDP
	 * p.184, CMPGTDP p.193, CMPLTDP p.207, MPYSPDP p.352, MPYDP p.318, MPYI p.334, MPYID
	 * p.335).
	 */
	public static List<OperandRead> operandReads(String base) {
		return switch (base) {
			case "ADDDP", "SUBDP", "CMPEQDP", "CMPLTDP", "CMPGTDP" ->
				List.of(new OperandRead(0, true, 0b10), new OperandRead(1, true, 0b10));
			case "MPYSPDP" -> List.of(new OperandRead(0, false, 0b11), new OperandRead(1, true, 0b10));
			case "MPYDP" -> List.of(new OperandRead(0, false, 0b0011), new OperandRead(0, true, 0b1100),
				new OperandRead(1, false, 0b0101), new OperandRead(1, true, 0b1010));
			case "MPYI", "MPYID" -> List.of(new OperandRead(0, false, 0b1111), new OperandRead(1, false, 0b1111));
			default -> List.of();
		};
	}

	/**
	 * Cycles over which the instruction reads its source operands, from E1: 2 for ADDDP,
	 * SUBDP, the DP compares and MPYSPDP, 4 for MPYDP, MPYI and MPYID (SPRUFE8B 4.2.9--4.2.16,
	 * MPYI p.334, MPYID p.335), 1 otherwise.
	 */
	public static int operandReadCycles(String base) {
		if (Set.of("ADDDP", "SUBDP", "CMPEQDP", "CMPLTDP", "CMPGTDP", "MPYSPDP").contains(base))
			return 2;
		if (Set.of("MPYDP", "MPYI", "MPYID").contains(base)) return 4;
		return 1;
	}

	/** Whether a register-pair result is written as two words one phase apart. */
	public static boolean splitsPairWrite(String base) {
		return SPLIT_PAIR.contains(base);
	}

	/**
	 * Cycles the instruction keeps its functional unit: 2 for ADDDP, SUBDP, the DP compares
	 * and MPYSP2DP, 3 for MPYSPDP, 4 for MPYDP, MPYI and MPYID, 1 otherwise (SPRUFE8B 4.2.7--4.2.16).
	 */
	public static int unitOccupancy(String base) {
		if (Set.of("ADDDP", "SUBDP", "CMPEQDP", "CMPLTDP", "CMPGTDP", "MPYSP2DP").contains(base))
			return 2;
		// SPRUFE8B MPYI p.334, MPYID p.335: functional unit latency 4.
		if (Set.of("MPYDP", "MPYI", "MPYID").contains(base)) return 4;
		if (base.equals("MPYSPDP")) return 3;
		return 1;
	}
}

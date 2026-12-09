// SPDX-License-Identifier: Apache-2.0
// @category C6000
//
// C6000InstructionTiming: the timing table the exact packet schedules use
// (tests/fixtures/instruction-timing.py). Pins one instruction of every timing class to its
// SPRUFE8B contract, and the base mnemonic of decoded and spelled-out instructions.

import java.util.OptionalInt;

import c6000.C6000InstructionTiming;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;

public class C6000InstructionTimingTest extends GhidraScript {
	private int failures;

	private void expect(String what, Object actual, Object expected) {
		if (!expected.equals(actual)) {
			println("FAIL " + what + ": " + actual + ", expected " + expected);
			failures++;
		}
	}

	private void latency(String base, int expected) {
		expect(base + " latency", C6000InstructionTiming.latency(base), OptionalInt.of(expected));
	}

	@Override
	protected void run() throws Exception {
		new DisassembleCommand(toAddr(0x1000L), new AddressSet(toAddr(0x1000L), toAddr(0x100bL)), true)
				.applyTo(currentProgram, monitor);
		String[] decoded = { "ADD", "B", "NOP" };
		for (int i = 0; i < decoded.length; i++) {
			Instruction instruction = getInstructionAt(toAddr(0x1000L + 4 * i));
			if (instruction == null) throw new AssertionError("no instruction at " + (0x1000 + 4 * i));
			expect(instruction + " base", C6000InstructionTiming.baseMnemonic(instruction), decoded[i]);
			latency(decoded[i], 1);
		}

		expect("predicated", C6000InstructionTiming.baseMnemonic("[!A2]B.S2"), "B");
		expect("compact marker", C6000InstructionTiming.baseMnemonic("_NOP"), "NOP");
		expect("unit suffix", C6000InstructionTiming.baseMnemonic("LDW.D1T1"), "LDW");

		latency("CPKT", 0);               // fetch-packet header: no execute phase
		latency("LDW", 5);                // SPRUFE8B 4.2.4: data in E5
		latency("STW", 3);                // SPRUFE8B 4.2.5: memory write in E3
		latency("MPY", 2);                // SPRUFE8B pp.320-350: dst in E2
		latency("ROTL", 2);               // SPRUFE8B pp.414-415
		latency("SAT", 2);                // SPRUFE8B p.437: flags one cycle after dst
		latency("MPYLI", 4);              // SPRUFE8B pp.344-345: pair write in E4
		latency("ADDSP", 4);
		latency("INTDP", 5);
		latency("ADDDP", 7);
		latency("MPYDP", 10);
		latency("MVC", 1);
		latency("SPLOOP", 1);
		expect("unknown latency", C6000InstructionTiming.latency("NOTANINSTRUCTION"), OptionalInt.empty());

		expect("ADDDP low word", C6000InstructionTiming.resultPhase("ADDDP"), OptionalInt.of(6));
		expect("MPYDP low word", C6000InstructionTiming.resultPhase("MPYDP"), OptionalInt.of(9));
		expect("SPDP low word", C6000InstructionTiming.resultPhase("SPDP"), OptionalInt.of(1));
		expect("ADD result phase", C6000InstructionTiming.resultPhase("ADD"), OptionalInt.empty());
		expect("ADDDP pair", C6000InstructionTiming.splitsPairWrite("ADDDP"), true);
		expect("ADDSP pair", C6000InstructionTiming.splitsPairWrite("ADDSP"), false);

		expect("MPYDP unit", C6000InstructionTiming.unitOccupancy("MPYDP"), 4);
		expect("MPYSPDP unit", C6000InstructionTiming.unitOccupancy("MPYSPDP"), 3);
		expect("ADDDP unit", C6000InstructionTiming.unitOccupancy("ADDDP"), 2);
		expect("ADD unit", C6000InstructionTiming.unitOccupancy("ADD"), 1);

		expect("AMR via MVC", C6000InstructionTiming.isOrdinaryMvcControlRegister("AMR"), true);
		expect("IRP via MVC", C6000InstructionTiming.isOrdinaryMvcControlRegister("IRP"), false);
		expect("SPKERNEL loop control", C6000InstructionTiming.isLoopBufferControl("SPKERNEL"), true);

		if (failures != 0) throw new AssertionError(failures + " instruction-timing failures");
		println("C6000_INSTRUCTION_TIMING_OK");
	}
}

// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Check the language the loader opinion chose for a tests/fixtures/elf-opinion.py ELF.

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.FileBytes;

public class C6000ElfOpinionTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		// Imported without -processor: the language comes from c6000.opinion, and its byte
		// order must be the ELF header's (EI_DATA, e_ident[5]: 1 little, 2 big).
		FileBytes file = currentProgram.getMemory().getAllFileBytes().get(0);
		byte data = file.getOriginalByte(5);
		String expected = "C6000:" + (data == 2 ? "BE" : "LE") + ":32:default";
		String language = currentProgram.getLanguageID().getIdAsString();
		String compiler = currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString();
		if (!language.equals(expected) || !compiler.equals("default")) {
			throw new AssertionError("EI_DATA " + data + ": got " + language + "/" + compiler +
				", expected " + expected + "/default");
		}
		println("C6000_ELF_OPINION_OK");
	}
}

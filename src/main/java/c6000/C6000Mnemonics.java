/* ###
 * Copyright 2026 ghidra-c6000 contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package c6000;

import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;

import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Instruction;

/**
 * Mnemonic strings cached per instruction prototype.
 *
 * {@link Instruction#getMnemonicString()} re-walks the SLEIGH constructor tree
 * on every call, and the whole-program branch scans that run after each batch
 * of new code call it for every instruction.
 *
 * For most root constructors the mnemonic is fixed by the prototype: literal
 * text plus subtables ({@code Cond}, the {@code CUnit*} unit suffixes, the
 * compact predicates, {@code FullMoveCrossSuffix}) whose every constructor
 * displays only literal text, and the constructor tree is what a SLEIGH
 * prototype is. The delay-slot {@code _} marker comes from the prototype too,
 * and is part of its hash.
 *
 * A few compact constructors glue operands into the mnemonic, as in
 * {@code MVK^CUnitLSD^" 0, "^RA97}, so the register or constant differs between
 * instructions of one prototype. Each glued part starts with a literal space,
 * and the predicate and unit subtables never display one, so a prototype either
 * always renders a space or never does. Those prototypes are not cached: their
 * mnemonic is rendered on every call, as before.
 *
 * Prototype hashes are only unique within a language, so the cache is keyed by
 * language first.
 */
final class C6000Mnemonics {
	private static final Map<Language, Map<InstructionPrototype, String>> CACHE =
		new WeakHashMap<>();

	/** Marks a prototype whose mnemonic carries glued operands. */
	private static final String GLUED = new String("glued");

	private C6000Mnemonics() { }

	/** Same string as {@code instruction.getMnemonicString()}. */
	static String of(Instruction instruction) {
		InstructionPrototype prototype = instruction.getPrototype();
		Map<InstructionPrototype, String> byPrototype;
		synchronized (CACHE) {
			byPrototype = CACHE.computeIfAbsent(prototype.getLanguage(),
				l -> new ConcurrentHashMap<>());
		}
		String mnemonic = byPrototype.get(prototype);
		if (mnemonic == GLUED) return instruction.getMnemonicString();
		if (mnemonic == null) {
			mnemonic = instruction.getMnemonicString();
			byPrototype.put(prototype, mnemonic.indexOf(' ') < 0 ? mnemonic : GLUED);
		}
		return mnemonic;
	}
}

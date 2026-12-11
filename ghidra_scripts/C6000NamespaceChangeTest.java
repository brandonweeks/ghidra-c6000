// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Delay-window recovery re-proves only what changed since its last pass, and falls back to every
// branch of the program after a change that names no address. Creating a namespace is such a
// change, and Ghidra's switch analysis makes one per switch: on an image with many switches
// nearly every pass was a full one. A namespace has no address and no proof reads one, so it
// must not count; a label put in it still names its own address.

import c6000.C6000ChangeTracker;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;

public class C6000NamespaceChangeTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		var tracker = C6000ChangeTracker.of(currentProgram);
		tracker.take(currentProgram);
		var symbols = currentProgram.getSymbolTable();
		Namespace table = symbols.createNameSpace(currentProgram.getGlobalNamespace(), "switchD_test", SourceType.ANALYSIS);
		Namespace inner = symbols.createNameSpace(table, "cases", SourceType.ANALYSIS);
		var changes = tracker.take(currentProgram);
		if (changes.unplaced() != 0)
			throw new AssertionError("creating namespaces counted as " + changes.unplaced() + " change(s) with no address");
		if (!changes.addresses().isEmpty())
			throw new AssertionError("creating namespaces changed " + changes.addresses());
		symbols.createLabel(toAddr(0x1000L), "caseD_0", inner, SourceType.ANALYSIS);
		changes = tracker.take(currentProgram);
		if (changes.unplaced() != 0 || !changes.addresses().contains(toAddr(0x1000L)))
			throw new AssertionError("a label in a namespace must name its address: " + changes.addresses() +
				", unplaced " + changes.unplaced());
		println("C6000_NAMESPACE_CHANGE_OK");
	}
}

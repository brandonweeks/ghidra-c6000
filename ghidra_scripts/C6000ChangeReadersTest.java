// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Register Branch Flow reads only the branches changed since it last looked, from its own account
// of the program's changes: delay-window recovery takes the shared account on every pass, and a
// change it had taken would otherwise never reach the other reader. Each reader must see every
// change once, whoever else has asked in between, and know nothing the first time it asks.

import c6000.C6000ChangeTracker;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SourceType;

public class C6000ChangeReadersTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		var tracker = C6000ChangeTracker.of(currentProgram);
		Object reader = new Object(), late = new Object();
		tracker.take(currentProgram);
		if (!tracker.take(currentProgram, reader).fresh()) throw new AssertionError("a reader's first account must be fresh");
		currentProgram.getSymbolTable().createLabel(toAddr(0x1000L), "first", SourceType.ANALYSIS);
		var shared = tracker.take(currentProgram);
		if (!shared.addresses().contains(toAddr(0x1000L))) throw new AssertionError("the shared account missed a label: " + shared.addresses());
		currentProgram.getSymbolTable().createLabel(toAddr(0x1008L), "second", SourceType.ANALYSIS);
		var own = tracker.take(currentProgram, reader);
		if (own.fresh() || own.unplaced() != 0 || !own.addresses().contains(toAddr(0x1000L)) || !own.addresses().contains(toAddr(0x1008L)))
			throw new AssertionError("a reader lost a change another account had taken: " + own.addresses());
		own = tracker.take(currentProgram, reader);
		if (!own.addresses().isEmpty()) throw new AssertionError("a reader saw a change twice: " + own.addresses());
		shared = tracker.take(currentProgram);
		if (shared.addresses().contains(toAddr(0x1000L)) || !shared.addresses().contains(toAddr(0x1008L)))
			throw new AssertionError("a reader's account disturbed the shared one: " + shared.addresses());
		if (!tracker.take(currentProgram, late).fresh()) throw new AssertionError("a later reader's first account must be fresh");
		println("C6000_CHANGE_READERS_OK");
	}
}

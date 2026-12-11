// SPDX-License-Identifier: Apache-2.0
// @category C6000
// A tests/fixtures/switch-case-data.py image. As preScript with "prepare": mark 0x1000 as the entry
// and lay an 8-byte string over the case at 0x1040. As postScript after auto-analysis: analysis
// ended (tools/verify.py fails the case when Ghidra reports a timeout), the string is still there,
// the dispatch keeps its three cases, the other two decoded, a warning marks the blocked case, and
// another switch pass over the unchanged function changes nothing: a pass that counted the case
// it cannot decode as a change refixed the body each time, and on firmware where the refix
// re-laid delay slots it queued the function again without end.

import c6000.C6000JumpTableAnalyzer;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.symbol.Reference;

public class C6000SwitchCaseDataTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length == 1 && getScriptArgs()[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			ghidra.program.model.data.DataUtilities.createData(currentProgram, toAddr(0x1040L), new StringDataType(), 8,
				ghidra.program.model.data.DataUtilities.ClearDataMode.CHECK_FOR_SPACE);
			return;
		}
		StringBuilder bad = new StringBuilder();
		var data = getDataAt(toAddr(0x1040L));
		if (data == null || !(data.getDataType() instanceof StringDataType)) bad.append(" the string at 1040 is gone;");
		var targets = new java.util.TreeSet<String>();
		var dispatch = getInstructionAt(toAddr(0x1018L));
		if (dispatch == null) bad.append(" no dispatch at 1018;");
		else for (Reference ref : dispatch.getReferencesFrom())
			if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) targets.add(ref.getToAddress().toString());
		if (!targets.equals(new java.util.TreeSet<>(java.util.List.of("00001020", "00001040", "00001060"))))
			bad.append(" dispatch targets " + targets + ";");
		for (long c : new long[] { 0x1020L, 0x1060L })
			if (getInstructionAt(toAddr(c)) == null) bad.append(" case " + Long.toHexString(c) + " not decoded;");
		if (currentProgram.getBookmarkManager().getBookmark(toAddr(0x1040L), BookmarkType.WARNING, "C6000 Jump Tables") == null)
			bad.append(" no warning at 1040;");
		var function = getFunctionAt(toAddr(0x1000L));
		if (function == null) bad.append(" no function at 1000;");
		else {
			int again = C6000JumpTableAnalyzer.recover(currentProgram, function.getBody(), monitor, new MessageLog());
			if (again != 0) bad.append(" a second pass changed " + again + " dispatch(es);");
		}
		if (bad.length() > 0) throw new AssertionError("switch-case-data:" + bad);
		println("C6000_SWITCH_CASE_DATA_OK");
	}
}

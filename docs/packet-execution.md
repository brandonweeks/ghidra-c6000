# Packet execution

`C6000PacketExecutor` runs C6000 code on a concrete Ghidra p-code state
(`PcodeExecutorState<byte[]>`, for example `BytesPcodeExecutorState`), one execute packet
per cycle, with the timing of [TI SPRUFE8B](https://www.ti.com/lit/ug/sprufe8b/sprufe8b.pdf)
chapters 3 and 4. It is meant for emulating code whose packets depend on that timing:
reading a register in a load's delay slots, branching in the delay slots of a branch, or a
software-pipelined loop. Ghidra's stock emulator runs each instruction to completion in
order, so it gets such code wrong.

```java
var state = new BytesPcodeExecutorState(program.getLanguage(), PcodeStateCallbacks.NONE);
// ... set registers and memory ...
var result = new C6000PacketExecutor(program, state).run(entry, pc -> pc.equals(stop), 10_000);
// result.stop is STOP_ADDRESS, IDLE or CYCLE_LIMIT; result.cycles; result.pc
```

## Cycle model

| Behaviour | Rule |
|---|---|
| Fetch | The packet at the program counter, past fetch-packet headers. Instructions are decoded from memory with the header's fields; the code need not be disassembled. |
| Reads | Every instruction of a packet reads the state as the cycle began (2.7). |
| Register writes | Each lands at the end of the cycle its `C6000InstructionTiming` phase names: E1 for single-cycle instructions and address updates, E5 for load data, the DP pair's high word a phase after its low word. An instruction sees its own earlier writes. |
| Late reads | ADDDP, SUBDP and the DP compares read the high source words in E2, MPYSPDP and MPYDP their words in the phases `C6000InstructionTiming.operandReads` lists, MPYI and MPYID both sources in E1 through E4. The instruction is evaluated once its last read phase has passed, on each word as its phase read it and on the predicate as of E1; a word read in several phases must not change between them, or it is refused. |
| Sticky status | ABS, SAT and the instructions that set CSR.SAT a cycle after dst (SADD, SSUB, SSHL, SMPY..., `C6000InstructionTiming.raisesSaturationLate`) on CSR/SSR, and floating-point instructions on FADCR/FAUCR/FMCR, write `FLAG | events`; only the events land, ORed in, so an MVC that clears the register in between is kept. |
| Memory | Loads and stores access memory at issue. They reach memory in the same phase, so their order relative to each other is the hardware's. |
| Branches | A branch to program memory lands five cycles after the cycle that issued it (3.5). A branch may issue in another's delay slots; two that land in the same cycle are refused. A taken branch to its own next address is a branch too: it lands over one already in flight. A landing ends the remaining NOP cycles. |
| CALLP | Links the execute packet after its own (A3 or B3), whatever the decode's `inst_next`. |
| Idle cycles | `NOP n`, `BNOP n`, `ADDKPC n`, CALLP and protected loads (3.10.2.2) hold the next fetch, exactly as the exact schedules count them. |
| Loops | A packet that starts with SPLOOP, SPLOOPD or SPLOOPW runs through `C6000LoopExecutor`, see [software-loop conformance](software-loop-conformance.md#executing-a-loop). The loop must be disassembled. |
| IDLE | Stops with `IDLE` and the address of the next packet. |
| Code | Fetched from the program's memory, not the state. P-code is cached by address and decoded again when the instruction's bytes there have changed, so a caller emulating code copied into place at run time writes the copy to program memory (and clears the listing there) before it is fetched. |
| Interrupts | The caller takes a maskable interrupt between runs. `interruptible()` is false while a branch is in flight, since the execute packets in a branch's delay slots cannot be interrupted (3.5); `interrupt(n, next)` makes IRP = `next`, PGIE = GIE, GIE = 0, ITSR = TSR, clears TSR's GIE, SGIE, XEN, CXM and EXC, sets INT, clears IFR bit n (5.4.4, Table 5-3) and returns ISTB + 32n to run from. Entry takes no cycles. |
| Stop | The stop predicate is tested at every fetch after the entry packet, once its idle cycles have passed. Writes still in flight land before `run` returns. |

## Not modelled

- Interrupt detection: IFR, IER and GIE are the caller's to check, and an interrupt cannot be
  taken within a software loop.
- B IRP returning ITSR to TSR (5.3.4.3): the SLEIGH moves PGIE to GIE only, so after a return
  TSR keeps INT set and the fields the interrupt cleared, apart from GIE.
- NMI and exceptions.
- A source word that changes between two phases that read it (MPYSPDP, MPYDP, MPYI,
  MPYID): refused.
- Instructions without a `C6000InstructionTiming` contract, and the TSC and other userops:
  refused.
- What `C6000LoopExecutor` leaves out: predicated SPLOOP/SPLOOPD, reload, and the four-cycle
  delay before the loop counter sees an MVC to ILC.

## Checks

`C6000PacketExecutorTest.java` runs the functions of the exact-schedule fixtures and requires
the registers, memory, final program counter and cycle count the
[exact compiler](pipeline-schedules.md) reaches for the same code. See
[regressions](regressions.md) for the fixture list.

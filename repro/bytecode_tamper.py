#!/usr/bin/env python3
"""
bytecode_tamper.py — Conceptual demonstration of how to exploit
GHSA-8v2h-4jpm-3wfm by tampering with ChakraCore bytecode.

This script illustrates the bytecode-level attack vector. It does NOT
produce a working exploit binary — it documents the exact bytes an
attacker would modify in a serialized bytecode cache or OOP-JIT shared
memory buffer to trigger the out-of-bounds access.

BACKGROUND
==========
ChakraCore bytecode uses the Reg1Unsigned1 layout for InitForInEnumerator:

    struct OpLayoutT_Reg1Unsigned1<SmallLayout> {
        RegSlot_OneByte R0;   // 1 byte  — register operand
        unsigned_OneByte C1;  // 1 byte  — forInLoopLevel
    };

    struct OpLayoutT_Reg1Unsigned1<MediumLayout> {
        RegSlot_TwoByte R0;   // 2 bytes
        unsigned_TwoByte C1;  // 2 bytes — forInLoopLevel (up to 65535)
    };

    struct OpLayoutT_Reg1Unsigned1<LargeLayout> {
        RegSlot R0;           // 4 bytes
        uint32 C1;            // 4 bytes — forInLoopLevel (up to 2^32-1)
    };

In normal operation, the ByteCodeEmitter sets C1 = funcInfo->AcquireForInLoopLevel(),
which is bounded by the actual nesting depth of for-in loops. The function body
metadata records GetForInLoopDepth() to match.

THE BUG
=======
When the JIT compiler processes this bytecode in IRBuilder::BuildReg1Unsigned1
(line 3101-3107 of IRBuilder.cpp), it reads C1 and passes it directly to
BuildForInEnumeratorOpnd(C1, offset) with NO runtime bounds check:

    case Js::OpCode::InitForInEnumerator:
    {
        IR::Instr *instr = IR::Instr::New(Js::OpCode::InitForInEnumerator, m_func);
        instr->SetSrc1(this->BuildSrcOpnd(R0));
        instr->SetSrc2(this->BuildForInEnumeratorOpnd(C1, offset));  // <-- NO CHECK
        this->AddInstr(instr, offset);
        return;
    }

BuildForInEnumeratorOpnd only has Assert(forInLoopLevel < GetForInLoopDepth()),
which is removed in release builds. It then computes:
    forInLoopLevel * sizeof(Js::ForInObjectEnumerator)
as an offset into an array, causing OOB read/write.

ATTACK VECTORS
==============
1. Bytecode cache tampering:
   - JsSerializeScript produces a bytecode buffer.
   - Attacker modifies the C1 field of the InitForInEnumerator opcode
     in the serialized buffer to a large value (e.g., 0xFFFF).
   - JsRunSerializedScript loads and JIT-compiles the tampered bytecode.
   - The JIT compiler hits BuildReg1Unsigned1 → InitForInEnumerator with
     the attacker-controlled forInLoopLevel, causing OOB.

2. OOP JIT shared memory:
   - In Microsoft Edge's out-of-process JIT architecture, the bytecode is
     placed in shared memory between the renderer and JIT server.
   - A compromised renderer can modify the bytecode in shared memory after
     validation but before the JIT reads it (TOCTOU).
   - The JIT server's IRBuilder reads the tampered forInLoopLevel and
     generates an OOB memory access.

TAMPER PROCEDURE (conceptual)
=============================
"""
import struct
import sys


def describe_tamper():
    """Print a description of the bytecode fields to modify."""

    print("=" * 70)
    print("GHSA-8v2h-4jpm-3wfm: Bytecode Tamper Analysis")
    print("=" * 70)
    print()
    print("Target opcode: InitForInEnumerator")
    print("  Bytecode encoding: Reg1Unsigned1 (SmallLayout)")
    print("  Layout: [opcode byte] [R0: 1 byte] [C1: 1 byte]")
    print()
    print("Normal bytecode (for-in depth = 1):")
    print("  C1 = 0x00  (forInLoopLevel = 0, within bounds)")
    print()
    print("Tampered bytecode:")
    print("  C1 = 0xFF  (forInLoopLevel = 255, WAY out of bounds)")
    print()

    # Show the OOB offset calculation
    # sizeof(Js::ForInObjectEnumerator) is typically ~120 bytes on x64
    sizeof_enumerator = 120  # approximate
    oob_level = 0xFF

    oob_offset = oob_level * sizeof_enumerator
    print(f"OOB access offset: {oob_level} * {sizeof_enumerator} = {oob_offset} bytes")
    print(f"  = 0x{oob_offset:X} bytes past the enumerator array base")
    print()

    # With MediumLayout, even larger values possible
    oob_level_medium = 0xFFFF
    oob_offset_medium = oob_level_medium * sizeof_enumerator
    print(f"With MediumLayout (C1 = 0xFFFF):")
    print(f"  OOB offset: {oob_level_medium} * {sizeof_enumerator} = {oob_offset_medium} bytes")
    print(f"  = ~{oob_offset_medium / (1024*1024):.1f} MB past array base")
    print()

    print("VULNERABLE CODE PATHS:")
    print("  1. IRBuilder.cpp:3105 — BuildReg1Unsigned1 → InitForInEnumerator")
    print("  2. IRBuilder.cpp:2970 — BuildProfiledReg1Unsigned1 → InitForInEnumerator")
    print("  3. IRBuilder.cpp:6938 — BuildBrBReturn → BrOnEmpty")
    print()
    print("MISSING CHECK (should be added before BuildForInEnumeratorOpnd calls):")
    print("  if (forInLoopLevel >= m_func->GetJITFunctionBody()->GetForInLoopDepth())")
    print("  {")
    print("      Js::Throw::FatalInternalError();")
    print("  }")
    print()
    print("EXISTING SAFE PATTERN (IRBuilder.cpp:2766, NewBlockScope):")
    print("  if (num >= m_func->GetJITFunctionBody()->GetInnerScopeCount())")
    print("  {")
    print("      Js::Throw::FatalInternalError();")
    print("  }")
    print()
    print("The fix is to add the same FatalInternalError guard to")
    print("BuildForInEnumeratorOpnd or to each caller before invoking it.")


if __name__ == "__main__":
    describe_tamper()

"""
Binary Semantic Mutation Engine
This script performs static binary obfuscation by identifying and substituting 
equivalent x86 and x86_64 instructions within executable ELF segments.
"""

import argparse
import csv
import lief
import shutil
import sys
from collections import Counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
from capstone.x86 import *
from keystone import Ks, KS_ARCH_X86, KS_MODE_64, KS_MODE_32


def same_register(op1, op2):
    """
    Validates semantic equivalence by ensuring two operands refer to the same register.
    Used to verify that mutation rules (e.g., XOR reg, reg -> SUB reg, reg) 
    maintain program logic.
    """
    return (
        op1.type == X86_OP_REG
        and op2.type == X86_OP_REG
        and op1.reg == op2.reg
    )


def get_executable_sections(binary):
    """
    Parses ELF segments to identify those with execution permissions (FLAGS.X).
    Returns a list of segments identified as executable code sections.
    """
    exec_segments = []
    for seg in binary.segments:
        try:
            if seg.flags & lief.ELF.Segment.FLAGS.X:
                exec_segments.append(seg)
        except Exception:
            continue
    return exec_segments


def build_engine(input_binary, output_binary, dry_run=False):
    """
    Main engine driver:
    1. Parses the binary structure via LIEF.
    2. Performs linear sweep disassembly.
    3. Identifies candidate instructions and applies semantic substitutions.
    4. Re-writes the binary with updated opcodes.
    """
    print(f"[*] Mode: {'DRY RUN' if dry_run else 'ACTIVE PATCHING'}")

    # Prepare environment: ensure we operate on a copy to preserve the original binary
    if not dry_run:
        shutil.copy2(input_binary, output_binary)

    binary = lief.parse(input_binary)
    if not binary:
        print("[-] Failed to parse binary")
        sys.exit(1)

    # --- Preflight Checks ---
    if not isinstance(binary, lief.ELF.Binary):
        print("[-] Error: Input is not an ELF binary")
        sys.exit(1)



    sections = get_executable_sections(binary)
    print(f"[*] Executable sections: {len(sections)}")

    # Load binary into buffer for byte-level manipulation
    with open(input_binary, "rb") as f:
        file_buffer = bytearray(f.read())

    # Detect architecture dynamically and initialize engines
    if binary.header.machine_type == lief.ELF.ARCH.X86_64:
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        ks = Ks(KS_ARCH_X86, KS_MODE_64)
    elif binary.header.machine_type == lief.ELF.ARCH.I386:
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        ks = Ks(KS_ARCH_X86, KS_MODE_32)
    else:
        print(f"[-] Error: Unsupported architecture ({binary.header.machine_type.name}).")
        sys.exit(1)

    # Configure disassembly engine settings
    md.detail = True
    md.skipdata = True

    instruction_counter = Counter()
    total_decoded = 0
    candidate_count = 0
    mutation_count = 0

    # Initialize log for auditing mutations
    csv_file = open("mutation_log.csv", "w", newline="")
    csv_writer = csv.writer(csv_file)
    csv_writer.writerow(["Address", "Original", "Replacement"])

    try:
        for section in sections:
            print(f"\n[*] Section VA={hex(section.virtual_address)} size={len(section.content)}")

            # Process in blocks to manage memory efficiency on large binaries
            chunk_size = 512 * 1024 
            code = bytes(section.content)
            base_va = section.virtual_address
            file_offset_base = section.file_offset

            offset = 0

            while offset < len(code):
                # Disassemble with lookahead to handle instruction boundaries
                chunk = code[offset : offset + chunk_size + 15]
                chunk_va = base_va + offset

                last_address = chunk_va
                last_size = 0

                for instr in md.disasm(chunk, chunk_va):
                    # Stop if current instruction exceeds the processing chunk boundary
                    if instr.address >= base_va + offset + chunk_size:
                        break

                    total_decoded += 1
                    if total_decoded % 250000 == 0:
                        print(f"    ... Decoded {total_decoded} instructions. Mutations: {mutation_count}")

                    last_address = instr.address
                    last_size = len(instr.bytes)

                    if instr.id == 0: # Handle invalid/data bytes
                        continue

                    instruction_counter[instr.mnemonic] += 1
                    replacement = None

                    # --- Candidate Selection Logic ---
                    if instr.mnemonic in ("xor", "test", "cmp", "xchg", "add", "sub", "or"):
                        candidate_count += 1

                    # --- Mutation Rules (Semantic Substitution) ---
                    
                    # Rule 1: XOR reg, reg -> SUB reg, reg
                    # Both result in zeroing the register, maintaining semantic integrity.
                    if (
                        instr.id == X86_INS_XOR
                        and len(instr.operands) == 2
                        and same_register(instr.operands[0], instr.operands[1])
                    ):
                        replacement = f"sub {instr.op_str}"

                    # Rule 2: TEST reg, reg -> OR reg, reg
                    # Both update FLAGS register similarly for the given operand.
                    elif (
                        instr.id == X86_INS_TEST
                        and len(instr.operands) == 2
                        and same_register(instr.operands[0], instr.operands[1])
                    ):
                        replacement = f"or {instr.op_str}"

                    # Rule 3: CMP reg, 0 -> TEST reg, reg
                    # Both effectively set ZF based on the value in the register.
                    # NOTE THIS RULE WILL BE IGNORED on 32 bit binaries
                    elif instr.mnemonic == "cmp":
                        if len(instr.operands) == 2 and instr.operands[1].type == X86_OP_IMM and instr.operands[1].imm == 0:
                            if instr.operands[0].type == X86_OP_REG:
                                reg_id = instr.operands[0].reg
                                reg_name = instr.reg_name(reg_id)
                                replacement = f"test {reg_name}, {reg_name}"

                    # Rule 4: xchg eax, ebx -> xchg ebx, eax
                    # Commutative property: swapping operands of xchg preserves semantic integrity.
                    elif (
                        instr.id == X86_INS_XCHG 
                        and len(instr.operands) == 2 
                        and not same_register(instr.operands[0], instr.operands[1])
                    ):
                        reg_id0 = instr.operands[0].reg
                        reg_id1 = instr.operands[1].reg
                        reg_name0 = instr.reg_name(reg_id0)
                        reg_name1 = instr.reg_name(reg_id1)
                        replacement = f"xchg {reg_name1}, {reg_name0}"      

                    # Rule 5: SUB reg, reg -> XOR reg, reg
                    # Both zero the register and clear CF/OF. Exact same encoding length.
                    elif (
                        instr.id == X86_INS_SUB
                        and len(instr.operands) == 2
                        and same_register(instr.operands[0], instr.operands[1])
                    ):
                        replacement = f"xor {instr.op_str}"

                    # Rule 6: OR reg, reg -> TEST reg, reg
                    # Inverse of Rule 2. Both update flags similarly without changing the register value.
                    elif (
                        instr.id == X86_INS_OR
                        and len(instr.operands) == 2
                        and same_register(instr.operands[0], instr.operands[1])
                    ):
                        replacement = f"test {instr.op_str}"

                    # Rule 7: ADD reg, 0 -> SUB reg, 0
                    elif instr.mnemonic == "add":
                        if (
                            len(instr.operands) == 2 
                            and instr.operands[1].type == X86_OP_IMM 
                            and instr.operands[1].imm == 0
                        ):
                            if instr.operands[0].type == X86_OP_REG:
                                reg_name = instr.reg_name(instr.operands[0].reg)
                                replacement = f"sub {reg_name}, 0"

                    # Rule 8: SUB reg, 0 -> ADD reg, 0
                    elif instr.mnemonic == "sub":
                        if (
                            len(instr.operands) == 2 
                            and instr.operands[1].type == X86_OP_IMM 
                            and instr.operands[1].imm == 0
                        ):
                            if instr.operands[0].type == X86_OP_REG:
                                reg_name = instr.reg_name(instr.operands[0].reg)
                                replacement = f"add {reg_name}, 0"                 

                    if not replacement:
                        continue

                    # Attempt re-assembly with Keystone
                    try:
                        new_bytes, _ = ks.asm(replacement, addr=instr.address)
                        new_bytes = bytes(new_bytes)
                    except Exception:
                        continue

                    # Validation: Ensure patch size is constant to prevent breaking jump offsets
                    if len(new_bytes) != len(instr.bytes):
                        continue

                    mutation_count += 1
                    csv_writer.writerow([hex(instr.address), f"{instr.mnemonic} {instr.op_str}", replacement])

                    # Apply patch in-place if not dry-run
                    if not dry_run:
                        phys_offset = instr.address - base_va + file_offset_base
                        file_buffer[phys_offset:phys_offset + len(new_bytes)] = new_bytes

                # Advance offset based on processed bytes
                bytes_processed = (last_address - chunk_va) + last_size
                offset += bytes_processed if bytes_processed > 0 else 1

    finally:
        csv_file.close()

    # --- Commit Changes ---
    if not dry_run:
        with open(output_binary, "wb") as f:
            f.write(file_buffer)
        print("\n[*] File successfully written to disk.")

    # --- Diagnostics Report ---
    print("\n================ DIAGNOSTICS ================")
    print(f"Sections analyzed     : {len(sections)}")
    print(f"Instructions decoded  : {total_decoded}")
    print(f"Candidates found      : {candidate_count}")
    print(f"Mutations applied     : {mutation_count}")
    print(f"Log written to        : mutation_log.csv")

    print("\nTop mnemonics found:")
    for inst, cnt in instruction_counter.most_common(10):
        print(f"{cnt:8} {inst}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Binary Semantic Mutation Engine")
    parser.add_argument("input_binary", help="Path to input ELF binary")
    parser.add_argument("output_binary", help="Path to write mutated binary")
    parser.add_argument("--dry-run", action="store_true", help="Analyze without writing changes")

    args = parser.parse_args()

    build_engine(
        args.input_binary,
        args.output_binary,
        args.dry_run
    )
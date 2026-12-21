#pragma once
// Clean-room x86 / x64 instruction length, control-flow, and RIP-relative decoder for ach_core.
// Covers standard Win32/Win64 function prologues, short stubs, hotpatch headers, and jump thunks.

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace ach_core {
namespace hde {

enum OpFlags : uint16_t {
    F_NONE           = 0x0000,
    F_MODRM          = 0x0001,
    F_IMM8           = 0x0002,
    F_IMM16          = 0x0004,
    F_IMM_OPSIZE     = 0x0008, // imm16 if 0x66 (and !REX.W), else imm32
    F_IMM_ADDRSIZE   = 0x0010, // moffs: 4/2 on x86, 8/4 on x64
    F_IMM_MOVREG     = 0x0020, // B8..BF: imm64 if REX.W on x64, else imm16/32
    F_REL            = 0x0040, // PC-relative immediate branch/call
    F_JMP            = 0x0080, // Unconditional direct relative JMP (EB / E9)
    F_CALL           = 0x0100, // Direct relative CALL (E8)
    F_JCC            = 0x0200, // Conditional relative Jcc (70..7F / 0F 80..8F)
    F_STOP           = 0x0400, // Terminates linear fallthrough (RET, JMP, INT3, HLT, UD2)
    F_INVALID64      = 0x0800, // Invalid opcode in 64-bit mode
    F_UNSUPPORTED    = 0x1000, // Valid or exotic opcode unsuitable for inline prologue relocation
    F_SPECIAL        = 0x2000  // Opcode requiring per-opcode handling (0F escape, F6/F7, FF, C8, etc.)
};

struct DecodedInst {
    uint8_t  length          = 0;
    bool     valid           = false;
    bool     unsupported     = false;
    bool     stops_flow      = false; // RET, unconditional JMP, INT3, UD2
    bool     is_ret          = false; // C2, C3, CA, CB
    bool     is_int3         = false; // CC
    bool     is_rip_relative = false; // x64 [RIP + disp32]
    bool     is_rel_branch   = false; // EB, E9, E8, 70..7F, 0F 80..8F
    bool     is_jmp          = false;
    bool     is_call         = false;
    bool     is_jcc          = false;
    uint8_t  jcc_cond        = 0;     // 0..15 condition code for Jcc
    uint8_t  opcode1         = 0;
    uint8_t  opcode2         = 0;
    bool     two_byte_op     = false;
    uint8_t  modrm           = 0;
    bool     has_modrm       = false;
    uint8_t  disp_offset     = 0;
    uint8_t  disp_size       = 0;
    int32_t  disp32          = 0;
    uint8_t  imm_offset      = 0;
    uint8_t  imm_size        = 0;
    int32_t  rel_imm         = 0;     // Sign-extended rel8 / rel16 / rel32
};

inline uint16_t GetOp1Flags(uint8_t op) noexcept {
    // Compact programmatic classification of all 256 primary x86/x64 opcodes (Intel SDM Vol. 2).
    const uint8_t hi = (op >> 4) & 0x0F;
    const uint8_t lo = op & 0x0F;

    // 0x00..0x3F: Standard ALU rows (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP)
    if (hi <= 0x03) {
        const uint8_t sub = op & 0x07;
        if (sub <= 3) return F_MODRM;
        if (sub == 4) return F_IMM8;
        if (sub == 5) return F_IMM_OPSIZE;
        if (op == 0x0F) return F_SPECIAL; // 2-byte escape
        // 06,07,0E,16,17,1E,1F (seg push/pop) and 27,2F,37,3F (BCD) are 1-byte on x86, invalid on x64
        return F_INVALID64;
    }

    // 0x40..0x4F: INC/DEC r32 on x86 (consumed as REX prefix on x64 before reaching here)
    if (hi == 0x04) {
        return F_NONE;
    }

    // 0x50..0x5F: PUSH/POP r32/r64
    if (hi == 0x05) {
        return F_NONE;
    }

    // 0x60..0x6F
    if (hi == 0x06) {
        switch (op) {
            case 0x60: case 0x61: return F_INVALID64;              // PUSHA / POPA
            case 0x62:            return F_UNSUPPORTED;            // BOUND / EVEX
            case 0x63:            return F_MODRM;                  // ARPL / MOVSXD
            case 0x68:            return F_IMM_OPSIZE;             // PUSH imm16/32
            case 0x69:            return F_MODRM | F_IMM_OPSIZE;   // IMUL r, r/m, imm16/32
            case 0x6A:            return F_IMM8;                   // PUSH imm8
            case 0x6B:            return F_MODRM | F_IMM8;         // IMUL r, r/m, imm8
            case 0x6C: case 0x6D:
            case 0x6E: case 0x6F: return F_NONE;                   // INS / OUTS
            default:              return F_UNSUPPORTED;
        }
    }

    // 0x70..0x7F: Short conditional jumps Jcc rel8
    if (hi == 0x07) {
        return F_IMM8 | F_REL | F_JCC;
    }

    // 0x80..0x8F
    if (hi == 0x08) {
        switch (lo) {
            case 0x0: return F_MODRM | F_IMM8;
            case 0x1: return F_MODRM | F_IMM_OPSIZE;
            case 0x2: return F_MODRM | F_IMM8 | F_INVALID64;
            case 0x3: return F_MODRM | F_IMM8;
            default:  return F_MODRM; // 84..8F (TEST, XCHG, MOV, LEA, POP r/m)
        }
    }

    // 0x90..0x9F
    if (hi == 0x09) {
        if (op == 0x9A) return F_SPECIAL | F_INVALID64; // CALL ptr16:16/32
        return F_NONE; // NOP, XCHG rAX, CBW/CDQE, CWD/CQO, FWAIT, PUSHF, POPF, SAHF, LAHF
    }

    // 0xA0..0xAF
    if (hi == 0x0A) {
        if (lo <= 0x3) return F_IMM_ADDRSIZE; // MOV AL/rAX, moffs
        if (op == 0xA8) return F_IMM8;        // TEST AL, imm8
        if (op == 0xA9) return F_IMM_OPSIZE;  // TEST rAX, imm16/32
        return F_NONE;                        // MOVS, CMPS, STOS, LODS, SCAS
    }

    // 0xB0..0xBF
    if (hi == 0x0B) {
        return (lo < 8) ? F_IMM8 : F_IMM_MOVREG;
    }

    // 0xC0..0xCF
    if (hi == 0x0C) {
        switch (op) {
            case 0xC0: case 0xC1: return F_MODRM | F_IMM8;
            case 0xC2:            return F_IMM16 | F_STOP;       // RET imm16
            case 0xC3:            return F_STOP;                 // RET
            case 0xC4: case 0xC5: return F_UNSUPPORTED;          // VEX / LES / LDS
            case 0xC6:            return F_MODRM | F_IMM8;       // MOV r/m8, imm8
            case 0xC7:            return F_MODRM | F_IMM_OPSIZE; // MOV r/m, imm16/32
            case 0xC8:            return F_SPECIAL;              // ENTER imm16, imm8
            case 0xC9:            return F_NONE;                 // LEAVE
            case 0xCA:            return F_IMM16 | F_STOP;       // RETF imm16
            case 0xCB:            return F_STOP;                 // RETF
            case 0xCC:            return F_STOP;                 // INT3
            case 0xCD:            return F_IMM8;                 // INT imm8
            case 0xCE:            return F_INVALID64 | F_STOP;   // INTO
            case 0xCF:            return F_STOP;                 // IRET
            default:              return F_UNSUPPORTED;
        }
    }

    // 0xD0..0xDF
    if (hi == 0x0D) {
        if (lo <= 0x3) return F_MODRM; // Shift by 1 / CL
        if (op == 0xD4 || op == 0xD5) return F_IMM8 | F_INVALID64;
        if (op == 0xD6) return F_INVALID64;
        if (op == 0xD7) return F_NONE; // XLAT
        return F_MODRM;                // D8..DF x87 FPU
    }

    // 0xE0..0xEF
    if (hi == 0x0E) {
        switch (op) {
            case 0xE0: case 0xE1:
            case 0xE2: case 0xE3: return F_IMM8 | F_REL | F_UNSUPPORTED; // LOOP/JRCXZ (do not relocate inline)
            case 0xE4: case 0xE5:
            case 0xE6: case 0xE7: return F_IMM8;
            case 0xE8:            return F_IMM_OPSIZE | F_REL | F_CALL;
            case 0xE9:            return F_IMM_OPSIZE | F_REL | F_JMP | F_STOP;
            case 0xEA:            return F_SPECIAL | F_INVALID64 | F_STOP; // JMP far
            case 0xEB:            return F_IMM8 | F_REL | F_JMP | F_STOP;
            default:              return F_NONE; // EC..EF IN/OUT DX
        }
    }

    // 0xF0..0xFF
    switch (op) {
        case 0xF1: return F_NONE;
        case 0xF4: return F_STOP;             // HLT
        case 0xF5: return F_NONE;             // CMC
        case 0xF6: return F_MODRM | F_SPECIAL; // GRP3 r/m8 (TEST has imm8)
        case 0xF7: return F_MODRM | F_SPECIAL; // GRP3 r/m (TEST has imm16/32)
        case 0xF8: case 0xF9: case 0xFA:
        case 0xFB: case 0xFC: case 0xFD:
            return F_NONE;
        case 0xFE: return F_MODRM;
        case 0xFF: return F_MODRM | F_SPECIAL; // GRP5 (INC/DEC/CALL/JMP/PUSH)
        default:   return F_UNSUPPORTED;
    }
}

inline uint16_t GetOp2Flags(uint8_t op2) noexcept {
    const uint8_t hi = (op2 >> 4) & 0x0F;

    // 0F 80..8F: Long conditional jumps Jcc rel16/32
    if (hi == 0x08) {
        return F_IMM_OPSIZE | F_REL | F_JCC;
    }
    // 0F 40..4F: CMOVcc
    if (hi == 0x04) {
        return F_MODRM;
    }
    // 0F 90..9F: SETcc
    if (hi == 0x09) {
        return F_MODRM;
    }
    // 0F 10..1F (SSE moves, prefetch, 0F 1F multi-byte NOP)
    if (hi == 0x01 || hi == 0x02) {
        return F_MODRM;
    }
    // 0F 50..6F (SSE/MMX reg/mem without imm)
    if (hi == 0x05 || hi == 0x06) {
        return F_MODRM;
    }
    // 0F 70..7F
    if (hi == 0x07) {
        if (op2 == 0x77) return F_NONE; // EMMS
        if (op2 >= 0x70 && op2 <= 0x73) return F_MODRM | F_IMM8; // PSHUF* / shift imm8
        return F_MODRM;
    }
    // 0F 30..3F
    if (hi == 0x03) {
        if (op2 == 0x38 || op2 == 0x3A) return F_SPECIAL; // 3-byte opcode escapes
        return F_NONE; // WRMSR, RDTSC, RDMSR, RDPMC, SYSENTER, SYSEXIT
    }
    // 0F 00..0F
    if (hi == 0x00) {
        switch (op2) {
            case 0x00: case 0x01: case 0x02: case 0x03: case 0x0D:
                return F_MODRM;
            case 0x05: case 0x06: case 0x07: case 0x08: case 0x09:
                return F_NONE;
            case 0x0B:
                return F_STOP; // UD2
            default:
                return F_UNSUPPORTED;
        }
    }
    // 0F A0..AF
    if (hi == 0x0A) {
        switch (op2) {
            case 0xA0: case 0xA1: case 0xA8: case 0xA9: case 0xA2: case 0xAA:
                return F_NONE; // PUSH/POP FS/GS, CPUID, RSM
            case 0xA4: case 0xAC:
                return F_MODRM | F_IMM8; // SHLD / SHRD imm8
            default:
                return F_MODRM; // BT, SHLD CL, BTS, SHRD CL, FENCE/XRSTOR, IMUL
        }
    }
    // 0F B0..BF
    if (hi == 0x0B) {
        if (op2 == 0xBA) return F_MODRM | F_IMM8; // GRP8 BT/BTS/BTR/BTC imm8
        return F_MODRM; // CMPXCHG, MOVZX, MOVSX, BSF, BSR, BTR, POPCNT, etc.
    }
    // 0F C0..CF
    if (hi == 0x0C) {
        if (op2 >= 0xC8) return F_NONE; // BSWAP r32/r64
        if (op2 == 0xC2 || (op2 >= 0xC4 && op2 <= 0xC6)) return F_MODRM | F_IMM8;
        return F_MODRM; // XADD, MOVNTI, CMPXCHG8B/16B
    }
    // 0F D0..FF (SIMD ALU)
    return F_MODRM;
}

inline DecodedInst Decode(const uint8_t* code, size_t maxBytes, bool is64) noexcept {
    DecodedInst out{};
    if (!code || maxBytes == 0) {
        return out;
    }

    const size_t limit = (maxBytes < 15) ? maxBytes : 15;
    size_t pos = 0;

    bool p66 = false;
    bool p67 = false;
    uint8_t rex = 0;

    // 1. Consume legacy prefixes (+ REX on x64)
    while (pos < limit) {
        const uint8_t b = code[pos];
        if (b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E ||
            b == 0x64 || b == 0x65) {
            rex = 0; // Legacy prefix after REX supersedes earlier REX
            ++pos;
            continue;
        }
        if (b == 0x66) {
            p66 = true;
            rex = 0;
            ++pos;
            continue;
        }
        if (b == 0x67) {
            p67 = true;
            rex = 0;
            ++pos;
            continue;
        }
        if (is64 && b >= 0x40 && b <= 0x4F) {
            rex = b;
            ++pos;
            continue;
        }
        break;
    }

    if (pos >= limit) {
        return out;
    }
    // 16-bit addressing mode in 32-bit protected mode is never safe to relocate inline
    if (!is64 && p67) {
        out.unsupported = true;
        return out;
    }

    const bool rexW = is64 && ((rex & 0x08) != 0);
    const uint8_t op1 = code[pos++];
    out.opcode1 = op1;

    uint16_t flags = GetOp1Flags(op1);
    if (is64 && (flags & F_INVALID64)) {
        return out;
    }

    // Handle 0x0F multi-byte opcode escapes
    if (op1 == 0x0F) {
        if (pos >= limit) return out;
        const uint8_t op2 = code[pos++];
        out.two_byte_op = true;
        out.opcode2 = op2;
        if (op2 == 0x38) {
            if (pos >= limit) return out;
            ++pos; // 3rd opcode byte
            flags = F_MODRM;
        } else if (op2 == 0x3A) {
            if (pos >= limit) return out;
            ++pos; // 3rd opcode byte
            flags = F_MODRM | F_IMM8;
        } else {
            flags = GetOp2Flags(op2);
        }
    }

    if (flags & F_UNSUPPORTED) {
        out.unsupported = true;
        return out;
    }

    // 2. Decode ModR/M + SIB + Displacement
    if (flags & F_MODRM) {
        if (pos >= limit) return out;
        const uint8_t modrm = code[pos++];
        out.has_modrm = true;
        out.modrm = modrm;

        const uint8_t mod = (modrm >> 6) & 0x03;
        const uint8_t reg = (modrm >> 3) & 0x07;
        const uint8_t rm  = modrm & 0x07;

        // Per-opcode group adjustments depending on ModR/M.reg
        if (!out.two_byte_op) {
            if (op1 == 0xF6 && reg <= 1) {
                flags |= F_IMM8; // TEST r/m8, imm8
            } else if (op1 == 0xF7 && reg <= 1) {
                flags |= F_IMM_OPSIZE; // TEST r/m, imm16/32
            } else if (op1 == 0xFF) {
                if (reg == 4 || reg == 5) {
                    flags |= F_STOP; // JMP r/m or JMP m16:32/64
                } else if (reg == 7) {
                    return out; // Invalid FF /7
                }
            }
        }

        bool hasSib = (mod != 3 && rm == 4);
        uint8_t sib = 0;
        if (hasSib) {
            if (pos >= limit) return out;
            sib = code[pos++];
        }

        if (mod == 1) {
            if (pos + 1 > limit) return out;
            out.disp_offset = static_cast<uint8_t>(pos);
            out.disp_size = 1;
            out.disp32 = static_cast<int8_t>(code[pos]);
            pos += 1;
        } else if (mod == 2 || (mod == 0 && rm == 5) || (mod == 0 && hasSib && (sib & 0x07) == 5)) {
            if (pos + 4 > limit) return out;
            out.disp_offset = static_cast<uint8_t>(pos);
            out.disp_size = 4;
            int32_t d = 0;
            std::memcpy(&d, code + pos, sizeof(int32_t));
            out.disp32 = d;
            // On x64, ONLY direct (mod == 0 && rm == 5) without SIB is RIP-relative!
            if (is64 && mod == 0 && rm == 5 && !hasSib) {
                out.is_rip_relative = true;
            }
            pos += 4;
        }
    }

    // 3. Special non-ModR/M immediates
    if (!out.two_byte_op) {
        if (op1 == 0xC8) { // ENTER imm16, imm8
            if (pos + 3 > limit) return out;
            out.imm_offset = static_cast<uint8_t>(pos);
            out.imm_size = 3;
            pos += 3;
        } else if (op1 == 0x9A || op1 == 0xEA) { // Far CALL / JMP on x86
            const size_t farBytes = p66 ? 4 : 6;
            if (pos + farBytes > limit) return out;
            out.imm_offset = static_cast<uint8_t>(pos);
            out.imm_size = static_cast<uint8_t>(farBytes);
            pos += farBytes;
            out.unsupported = true;
            return out;
        }
    }

    // 4. Standard Immediate operands
    size_t immBytes = 0;
    if (flags & F_IMM8) {
        immBytes = 1;
    } else if (flags & F_IMM16) {
        immBytes = 2;
    } else if (flags & F_IMM_OPSIZE) {
        // On x64, near branches E8/E9/0F 8x always take rel32 regardless of 0x66 in standard Windows code;
        // if 0x66 is used on a branch, reject inline relocation cleanly.
        if ((flags & F_REL) && p66) {
            out.unsupported = true;
            return out;
        }
        immBytes = (p66 && !rexW) ? 2 : 4;
    } else if (flags & F_IMM_ADDRSIZE) {
        if (is64) {
            immBytes = p67 ? 4 : 8;
        } else {
            immBytes = p67 ? 2 : 4;
        }
    } else if (flags & F_IMM_MOVREG) {
        if (rexW) {
            immBytes = 8;
        } else {
            immBytes = p66 ? 2 : 4;
        }
    }

    if (immBytes > 0) {
        if (pos + immBytes > limit) return out;
        out.imm_offset = static_cast<uint8_t>(pos);
        out.imm_size = static_cast<uint8_t>(immBytes);
        if (flags & F_REL) {
            out.is_rel_branch = true;
            if (immBytes == 1) {
                out.rel_imm = static_cast<int8_t>(code[pos]);
            } else if (immBytes == 2) {
                int16_t r16 = 0;
                std::memcpy(&r16, code + pos, sizeof(int16_t));
                out.rel_imm = r16;
            } else if (immBytes == 4) {
                int32_t r32 = 0;
                std::memcpy(&r32, code + pos, sizeof(int32_t));
                out.rel_imm = r32;
            }
        }
        pos += immBytes;
    }

    out.length = static_cast<uint8_t>(pos);
    out.valid = true;
    out.stops_flow = (flags & F_STOP) != 0;
    out.is_jmp = (flags & F_JMP) != 0;
    out.is_call = (flags & F_CALL) != 0;
    out.is_jcc = (flags & F_JCC) != 0;
    if (out.is_jcc) {
        out.jcc_cond = out.two_byte_op ? (out.opcode2 & 0x0F) : (out.opcode1 & 0x0F);
    }
    if (!out.two_byte_op) {
        out.is_ret = (op1 == 0xC2 || op1 == 0xC3 || op1 == 0xCA || op1 == 0xCB);
        out.is_int3 = (op1 == 0xCC);
    }
    return out;
}

} // namespace hde
} // namespace ach_core

// See LICENSE for license details.

#include "disasm.h"
#include "decode_macros.h"
#include "platform.h"
#include <cassert>
#include <string>
#include <vector>
#include <cstdarg>
#include <sstream>
#include <cstdlib>
#include <cstring>
// For std::reverse and std::array:
#include <algorithm>
#include <array>

#ifdef __GNUC__
# pragma GCC diagnostic ignored "-Wunused-variable"
#endif

// Indicates that the next arg (only) is optional.
// If the result of converting the next arg to a string is ""
// then it will not be printed.
static const arg_t* opt = nullptr;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.i_imm()) + '(' + xpr_name[insn.rs1()] + ')';
  }
} load_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_lbimm()) + '(' + xpr_name[insn.rvc_rs1s()] + ')';
  }
} rvb_b_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_lhimm()) + '(' + xpr_name[insn.rvc_rs1s()] + ')';
  }
} rvb_h_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.s_imm()) + '(' + xpr_name[insn.rs1()] + ')';
  }
} store_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::string("(") + xpr_name[insn.rs1()] + ')';
  }
} base_only_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::string("(") + xpr_name[insn.rs2()] + ')';
  }
} base_rs2_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rd()];
  }
} xrd;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rs1()];
  }
} xrs1;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((uint32_t)insn.rvc_index());
  }
} rvcm_jt_index;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    int rlist = insn.rvc_rlist();
    switch(rlist) {
      case 4: return "{ra}";
      case 5: return "{ra, s0}";
      case 15: return "{ra, s0-s11}";
      default: return "{ra, s0-s" + std::to_string(rlist - 5)+'}';
    }
  }
} rvcm_pushpop_rlist;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return '-' + std::to_string(insn.zcmp_stack_adjustment(32));
  }
} rvcm_push_stack_adj_32;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return '-' + std::to_string(insn.zcmp_stack_adjustment(64));
  }
} rvcm_push_stack_adj_64;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string(insn.zcmp_stack_adjustment(32));
  }
} rvcm_pop_stack_adj_32;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string(insn.zcmp_stack_adjustment(64));
  }
} rvcm_pop_stack_adj_64;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rs2()];
  }
} xrs2;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rs3()];
  }
} xrs3;

// RV32 P-extension register pair arguments (even register number)
struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rd_p()];
  }
} xrd_p;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rs1_p()];
  }
} xrs1_p;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rs2_p()];
  }
} xrs2_p;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return frm_name(insn.rm());
  }
} rm;

// The rounding mode of an FP operation, left out when it is the default:
// DYN for most operations, and RNE for the ones the rounding mode cannot
// affect, such as widening conversions (rm_exact), as LLVM prints them.
struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return insn.rm() == 7 ? "" : frm_name(insn.rm());
  }
} rm_opt;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return insn.rm() == 0 ? "" : frm_name(insn.rm());
  }
} rm_exact;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return fpr_name[insn.rd()];
  }
} frd;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return fpr_name[insn.rs1()];
  }
} frs1;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return fpr_name[insn.rs2()];
  }
} frs2;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return fpr_name[insn.rs3()];
  }
} frs3;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    switch (insn.csr())
    {
      #define DECLARE_CSR(name, num) case num: return #name;
      #include "encoding.h"
      #undef DECLARE_CSR
      default:
      {
        char buf[16];
        snprintf(buf, sizeof buf, "unknown_%03" PRIx64, insn.csr());
        return std::string(buf);
      }
    }
  }
} csr;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.i_imm());
  }
} imm;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.shamt());
  }
} shamt;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    std::stringstream s;
    s << std::hex << "0x" << ((uint32_t)insn.u_imm() >> 12);
    return s.str();
  }
} bigimm;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string(insn.rs1());
  }
} zimm5;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string(insn.v_zimm6());
  }
} v_zimm6;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    static const char* table[32] = {
      "-1.0",
      "min",
      "1.52587890625e-05",
      "3.0517578125e-05",
      "0.00390625",
      "0.0078125",
      "0.0625",
      "0.125",
      "0.25",
      "0.3125",
      "0.375",
      "0.4375",
      "0.5",
      "0.625",
      "0.75",
      "0.875",
      "1.0",
      "1.25",
      "1.5",
      "1.75",
      "2.0",
      "2.5",
      "3.0",
      "4.0",
      "8.0",
      "16.0",
      "128.0",
      "256.0",
      "32768.0",
      "65536.0",
      "inf",
      "nan"
    };

    return table[insn.rs1()];
  }
} fli_imm;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    int32_t target = insn.sb_imm();
    std::string s = target >= 0 ? "pc + " : "pc - ";
    s += std::to_string(abs(target));
    return s;
  }
} branch_target;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    std::stringstream s;
    int32_t target = insn.uj_imm();
    char sign = target >= 0 ? '+' : '-';
    s << "pc " << sign << std::hex << " 0x" << abs(target);
    return s.str();
  }
} jump_target;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rvc_rs1()];
  }
} rvc_rs1;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rvc_rs2()];
  }
} rvc_rs2;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return fpr_name[insn.rvc_rs2()];
  }
} rvc_fp_rs2;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rvc_rs1s()];
  }
} rvc_rs1s;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[insn.rvc_rs2s()];
  }
} rvc_rs2s;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[RVC_R1S];
  }
} rvc_r1s;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return xpr_name[RVC_R2S];
  }
} rvc_r2s;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return fpr_name[insn.rvc_rs2s()];
  }
} rvc_fp_rs2s;

struct : public arg_t {
  std::string to_string(insn_t UNUSED insn) const override {
    return xpr_name[X_SP];
  }
} rvc_sp;

struct : public arg_t {
  std::string to_string(insn_t UNUSED insn) const override {
    return xpr_name[X_RA];
  }
} rvc_ra;

struct : public arg_t {
  std::string to_string(insn_t UNUSED insn) const override {
    return xpr_name[X_T0];
  }
} rvc_t0;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_imm());
  }
} rvc_imm;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_addi4spn_imm());
  }
} rvc_addi4spn_imm;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_addi16sp_imm());
  }
} rvc_addi16sp_imm;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_lwsp_imm());
  }
} rvc_lwsp_imm;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)(insn.rvc_imm() & 0x3f));
  }
} rvc_shamt;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    std::stringstream s;
    s << std::hex << "0x" << ((uint32_t)insn.rvc_imm() << 12 >> 12);
    return s.str();
  }
} rvc_uimm;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_lwsp_imm()) + '(' + xpr_name[X_SP] + ')';
  }
} rvc_lwsp_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_ldsp_imm()) + '(' + xpr_name[X_SP] + ')';
  }
} rvc_ldsp_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_swsp_imm()) + '(' + xpr_name[X_SP] + ')';
  }
} rvc_swsp_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_sdsp_imm()) + '(' + xpr_name[X_SP] + ')';
  }
} rvc_sdsp_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_lw_imm()) + '(' + xpr_name[insn.rvc_rs1s()] + ')';
  }
} rvc_lw_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rvc_ld_imm()) + '(' + xpr_name[insn.rvc_rs1s()] + ')';
  }
} rvc_ld_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    int32_t target = insn.rvc_b_imm();
    std::string s = target >= 0 ? "pc + " : "pc - ";
    s += std::to_string(abs(target));
    return s;
  }
} rvc_branch_target;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    int32_t target = insn.rvc_j_imm();
    std::string s = target >= 0 ? "pc + " : "pc - ";
    s += std::to_string(abs(target));
    return s;
  }
} rvc_jump_target;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::string("(") + xpr_name[insn.rs1()] + ')';
  }
} v_address;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return vr_name[insn.rd()];
  }
} vd;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return vr_name[insn.rs1()];
  }
} vs1;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return vr_name[insn.rs2()];
  }
} vs2;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return vr_name[insn.rd()];
  }
} vs3;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return insn.v_vm() ? "" : "v0.t";
  }
} vm;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return vr_name[insn.rs2() & -8];
  }
} bdota_vs2;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    int ci = 8 * (insn.rs2() % 8);
    return std::to_string(ci);
  }
} bdota_ci;

struct : public arg_t {
  std::string to_string(insn_t UNUSED insn) const override {
    return "v0";
  }
} v0;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.v_simm5());
  }
} v_simm5;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    std::stringstream s;
    int sew = insn.v_sew();
    int lmul = insn.v_lmul();
    auto vta = insn.v_vta() == 1 ? "ta" : "tu";
    auto vma = insn.v_vma() == 1 ? "ma" : "mu";
    int newType = (insn.bits() & 0x80000000) ? insn.v_zimm10() : insn.v_zimm11();
    // if bit 31 is set, this is vsetivli and there is a 10-bit vtype, else this is vsetvli and there is an 11-bit vtype
    // If the provided vtype has reserved bits, display the hex version of the vtype instead
    if ((newType >> 9) != 0) {
      s << "0x" << std::hex << newType;
    } else {
      // vtype.altfmt selects the alternate format, e.g. e8alt
      s << "e" << sew << ((newType >> 8) ? "alt" : "");
      if(insn.v_frac_lmul()) {
        std::string lmul_str = "";
        switch(lmul){
          case 3:
            lmul_str = "f2";
            break;
          case 2:
            lmul_str = "f4";
            break;
          case 1:
            lmul_str = "f8";
            break;
          default:
            assert(true && "unsupport fractional LMUL");
        }
        s << ", m" << lmul_str;
      } else {
        s << ", m" << (1 << lmul);
      }
      s << ", " << vta << ", " << vma;
    }

    return s.str();
  }
} v_vtype;

struct : public arg_t {
  std::string to_string(insn_t UNUSED insn) const override {
    return "x0";
  }
} x0;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    std::string s;
    auto iorw = insn.iorw();
    bool has_pre = false;
    static const char type[] = "wroi";
    for (int i = 7; i >= 4; --i) {
      if (iorw & (1ul << i)) {
        s += type[i - 4];
        has_pre = true;
      }
    }

    s += (has_pre ? "," : "");
    for (int i = 3; i >= 0; --i) {
      if (iorw & (1ul << i)) {
        s += type[i];
      }
    }

    return s;
  }
} iorw;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.p_imm8());
  }
} p_imm8;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.p_imm10csl());
  }
} p_imm10csl;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.p_imm10csr());
  }
} p_imm10csr;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.p_imm10csrw());
  }
} p_imm10csrw;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.shamtd());
  }
} shamtd;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.shamtw());
  }
} shamtw;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.shamth());
  }
} shamth;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.shamtb());
  }
} shamtb;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.b_imm5());
  }
} b_imm5;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.bs());
  }
} bs;

struct : public arg_t {
  std::string to_string(insn_t insn) const override {
    return std::to_string((int)insn.rcon());
  }
} rcon;

std::string disassembler_t::disassemble(insn_t insn) const
{
  const disasm_insn_t* disasm_insn = lookup(insn);
  return disasm_insn ? disasm_insn->to_string(insn) : "unknown";
}

// ---------------------------------------------------------------------------
// Extension requirements for the flat opcode table, like binutils'
// riscv_insn_class. A requirement is an isa_extension_t ('M', EXT_ZBA, ...),
// BASE for none, or one of the conditions below that no single extension
// expresses. The non-strict pass treats a requirement as met, except the
// ones that choose between encodings that several extensions share.
// ---------------------------------------------------------------------------
enum : uint16_t {
  BASE = 0,
  ANY_V = NUM_ISA_EXTENSIONS,   // V or any Zve*
  F_OR_ZFINX,
  D_OR_ZDINX,
  ZFH_OR_ZVFH,
  ZBB_OR_ZBKB,
  ZKND_OR_ZKNE,
  ZVKNHA_OR_ZVKNHB,
  ZVQWBDOTA8I_OR_16I,
  ZVQWDOTA8I_OR_16I,
  // also checked by the non-strict pass:
  ZICFISS_ON,                   // Zicfiss reuses Zimop/Zcmop encodings
  NO_ZICFISS,
  IS_RV64_OR_ZCLSD,             // c.ld/c.sd and friends rather than c.flw/c.fsw
};

// RV32/RV64 test the maximum XLEN, and the non-strict pass drops them.
// IS_RV32/IS_RV64 hold in both passes: those encodings mean different
// instructions on RV32 and RV64. STRICT_RV32 is RV32 in the strict pass only.
enum xlen_req : uint8_t { ANY_XLEN, RV32, RV64, IS_RV32, IS_RV64, STRICT_RV32 };

static bool requirement_met(unsigned r, const isa_parser_t *isa, bool s)
{
  const auto on = [&](unsigned e) { return isa->extension_enabled(isa_extension_t(e)); };
  switch (r) {
    case BASE:               return true;
    case ANY_V:              return isa->has_any_vector() || !s;
    case F_OR_ZFINX:         return on('F') || on(EXT_ZFINX) || !s;
    case D_OR_ZDINX:         return on('D') || on(EXT_ZDINX) || !s;
    case ZFH_OR_ZVFH:        return on(EXT_ZFH) || on(EXT_ZVFH) || !s;
    case ZBB_OR_ZBKB:        return on(EXT_ZBB) || on(EXT_ZBKB) || !s;
    case ZKND_OR_ZKNE:       return on(EXT_ZKND) || on(EXT_ZKNE) || !s;
    case ZVKNHA_OR_ZVKNHB:   return on(EXT_ZVKNHA) || on(EXT_ZVKNHB) || !s;
    case ZVQWBDOTA8I_OR_16I: return on(EXT_ZVQWBDOTA8I) || on(EXT_ZVQWBDOTA16I) || !s;
    case ZVQWDOTA8I_OR_16I:  return on(EXT_ZVQWDOTA8I) || on(EXT_ZVQWDOTA16I) || !s;
    case ZICFISS_ON:         return on(EXT_ZICFISS);
    case NO_ZICFISS:         return !on(EXT_ZICFISS);
    case IS_RV64_OR_ZCLSD:   return isa->get_max_xlen() == 64 || on(EXT_ZCLSD);
    default:                 return on(r) || !s;
  }
}

static bool xlen_met(xlen_req x, const isa_parser_t *isa, bool s)
{
  const unsigned xlen = isa->get_max_xlen();
  switch (x) {
    case ANY_XLEN:    return true;
    case RV32:        return xlen == 32 || !s;
    case RV64:        return xlen == 64 || !s;
    case IS_RV32:     return xlen == 32;
    case IS_RV64:     return xlen == 64;
    case STRICT_RV32: return xlen == 32 && s;
  }
  return false;
}

struct disasm_opcode_t {
  const char *name;
  uint32_t match;
  uint32_t mask;
  const char *fmt;
  uint16_t ext;     // requirement, see requirement_met()
  xlen_req xlen;
  uint16_t ext2;    // a second requirement, also needed

  constexpr disasm_opcode_t(const char *name, uint32_t match, uint32_t mask, const char *fmt,
                            uint16_t ext = BASE, xlen_req xlen = ANY_XLEN, uint16_t ext2 = BASE)
    : name(name), match(match), mask(mask), fmt(fmt), ext(ext), xlen(xlen), ext2(ext2) {}

  bool enabled(const isa_parser_t *isa, bool strict) const
  {
    return requirement_met(ext, isa, strict) && requirement_met(ext2, isa, strict) && xlen_met(xlen, isa, strict);
  }
};

// Explicit format-character → arg_t* mapping table.
// This struct array is the definitive reference for all format characters —
// the lookup array is derived from it, so there is no hidden mapping elsewhere.
// '?' is the optional-argument marker and is handled separately in parse_fmt.
static const struct { char code; const arg_t *arg; } fmt_chars[] = {
  // Integer registers (follows binutils riscv-dis.c convention)
  {'d', &xrd},    // rd   — integer destination
  {'s', &xrs1},   // rs1  — integer source 1
  {'t', &xrs2},   // rs2  — integer source 2
  {'r', &xrs3},   // rs3  — integer source 3 (R4-type, e.g. fmadd)
  // Floating-point registers
  {'D', &frd},    // frd  — FP destination
  {'S', &frs1},   // frs1 — FP source 1
  {'T', &frs2},   // frs2 — FP source 2
  {'R', &frs3},   // frs3 — FP source 3 (FP fused multiply-add)
  // Vector registers
  {'A', &vd},     // vd   — VECTOR destination
  {'B', &vs1},    // vs1  — VECTOR source 1
  {'C', &vs2},    // vs2  — VECTOR source 2
  {'[', &bdota_vs2}, // vs2 group base (Zvbdota)
  {']', &bdota_ci},  // ci field (Zvbdota)
  {'G', &vs3},    // vs3  — VECTOR source 3 (VECTOR store data)
  // P-extension register pairs (even-numbered registers)
  {'P', &xrd_p},  // rdp  — integer register pair destination
  {'Q', &xrs1_p}, // rs1p — integer register pair source 1
  {'U', &xrs2_p}, // rs2p — integer register pair source 2
  // Immediates — standard
  {'j', &imm},       // I-type signed immediate (addi, lw, jalr, ...)
  {'Z', &shamt},     // shift amount, fixed width (slliw, P-extension, ...)
  {'~', &shamt},     // XLEN-wide shift amount (slli, srli, srai, ...)
  {'u', &bigimm},    // U-type upper immediate >> 12, hex (lui, auipc)
  {'z', &zimm5},     // zero-extended 5-bit immediate (CSR uimm, vsetivli)
  // Immediates — VECTOR
  {'5', &v_simm5},   // VECTOR signed 5-bit immediate
  {'6', &v_zimm6},   // VECTOR zero-extended 6-bit immediate (Zvbb ror/vror)
  {'L', &fli_imm},   // FLI float-constant index (Zfa fli.s/d/h)
  {'W', &v_vtype},   // vtype field (vsetvli, vsetivli)
  // Immediates — branch/jump targets
  {'p', &branch_target}, // B-type PC-relative branch target
  {'a', &jump_target},   // J-type PC-relative jump target (jal)
  // Immediates — other
  {'>', &b_imm5},    // branch immediate (Zibi beqi/bnei)
  // Immediates — P-extension
  {'7', &p_imm8},       // packed 8-bit immediate
  {'$', &p_imm10csl},   // packed 10-bit immediate (left-shift)
  {'%', &p_imm10csr},   // packed 10-bit immediate (right-shift)
  {'&', &p_imm10csrw},  // packed 10-bit immediate (right-shift, wider)
  // Shamt variants (width-specific shift amounts for P-extension)
  {'\'', &shamtd},  // 64-bit shamt
  {'<',  &shamtw},  // 32-bit shamt
  {';',  &shamth},  // 16-bit shamt
  {':',  &shamtb},  // 8-bit  shamt
  // Scalar crypto arguments
  {'-', &bs},    // AES byte-select (aes32dsi, aes32esi, sm4ed, sm4ks)
  {'+', &rcon},  // AES round constant (aes64ks1i)
  // Memory addresses
  {'o', &load_address},       // imm(rs1)  — load  offset+base
  {'q', &store_address},      // imm(rs1)  — store offset+base
  {'(', &base_only_address},  // (rs1)     — base-only (AMO, VECTOR)
  {')', &base_rs2_address},   // (rs2)     — base-only in rs2 (Zilx)
  // CSR / special
  {'E', &csr},            // CSR register number
  {'m', &rm},             // floating-point rounding mode
  {'I', &iorw},           // fence predecessor/successor bits
  {'0', &x0},             // literal x0 (vmv.x.s, vmv.s.x)
  // Vector mask operands
  {'k', &vm},   // optional mask (v0.t or absent)
  {'K', &v0},   // literal v0 (vadc, vsbc, vmerge destination mask)
  // RVC — full-width registers (5-bit fields in CR/CI formats)
  {'e', &rvc_rs1},     // rs1  5-bit (c.jr, c.jalr, c.slli, ...)
  {'f', &rvc_rs2},     // rs2  5-bit (c.mv, c.add, c.swsp, ...)
  {'F', &rvc_fp_rs2},  // frs2 5-bit (c.fswsp, c.fsdsp)
  // RVC — compressed registers (3-bit CL/CS/CA/CB fields, offset by 8)
  {'H', &rvc_rs1s},    // rs1' 3-bit (c.lw, c.sw, c.add, c.sub, ...)
  {'J', &rvc_rs2s},    // rs2' 3-bit
  {'#', &rvc_fp_rs2s}, // frs2' 3-bit (c.flw, c.fld, ...)
  // RVC — fixed-register aliases
  {'N', &rvc_sp},   // x2  (sp)  — c.lwsp, c.ldsp, c.addi16sp
  {'X', &rvc_ra},   // x1  (ra)  — c.sspush
  {'Y', &rvc_t0},   // x5  (t0)  — c.sspopchk
  {'V', &rvc_r1s},  // first  register of cm.mva01s / cm.mvsa01
  {'O', &rvc_r2s},  // second register of cm.mva01s / cm.mvsa01
  // RVC — immediates
  {'i', &rvc_imm},             // general nzimm6
  {'n', &rvc_addi4spn_imm},    // c.addi4spn (nzuimm8)
  {'x', &rvc_addi16sp_imm},    // c.addi16sp (nzimm10)
  {'l', &rvc_lwsp_imm},        // c.lwsp (uimm6)
  {'h', &rvc_shamt},           // c.slli/c.srli/c.srai shamt
  {'b', &rvc_uimm},            // c.lui upper immediate
  // RVC — memory addresses
  {'@', &rvc_lwsp_address},  // uimm6(sp) — c.lwsp
  {'M', &rvc_ldsp_address},  // uimm6(sp) — c.ldsp
  {'_', &rvc_swsp_address},  // uimm6(sp) — c.swsp
  {'g', &rvc_sdsp_address},  // uimm6(sp) — c.sdsp
  {'c', &rvc_lw_address},    // uimm5(rs1') — c.lw / c.sw
  {'v', &rvc_ld_address},    // uimm5(rs1') — c.ld / c.sd
  // RVC — branch/jump targets
  {'y', &rvc_branch_target}, // c.beqz / c.bnez target
  {'w', &rvc_jump_target},   // c.j target
  // Zcmp push/pop
  {'1', &rvcm_jt_index},          // cm.jt / cm.jalt index
  {'!', &rvcm_pushpop_rlist},     // {ra, s0-sN} register list
  {'2', &rvcm_push_stack_adj_32}, // stack adjustment (push, RV32)
  {'4', &rvcm_push_stack_adj_64}, // stack adjustment (push, RV64)
  {'3', &rvcm_pop_stack_adj_32},  // stack adjustment (pop,  RV32)
  {'8', &rvcm_pop_stack_adj_64},  // stack adjustment (pop,  RV64)
  // Zcb byte/halfword addresses
  {'*', &rvb_b_address}, // byte-scaled offset (c.lbu, c.sb)
  {'/', &rvb_h_address}, // halfword-scaled offset (c.lhu, c.lh, c.sh)
};

// Build an O(1) lookup array from the explicit fmt_chars table above.
static const arg_t *fmt_char_to_arg(char c)
{
  static const auto lut = []() {
    std::array<const arg_t*, 128> t{};
    for (const auto& e : fmt_chars) {
      assert(t[(uint8_t)e.code] == nullptr && "duplicate format character");
      t[(uint8_t)e.code] = e.arg;
    }
    return t;
  }();
  return static_cast<unsigned char>(c) < 128 ? lut[static_cast<unsigned char>(c)] : nullptr;
}

static std::vector<const arg_t *> parse_fmt(const char *fmt)
{
  std::vector<const arg_t *> args;
  args.reserve(strlen(fmt));
  for (const char *p = fmt; *p; p++) {
    if (*p == '?') { args.push_back(opt); continue; }
    const arg_t *a = fmt_char_to_arg(*p);
    assert(a != nullptr);
    args.push_back(a);
  }
  return args;
}

// Vector segment/element-width encoding constants
// SEG(n): encodes n segments into the nf field (bits 31:29); seg2 → NF=1, seg8 → NF=7
static constexpr uint32_t SEG(unsigned n) { return (n-1U) << 29; }
static constexpr uint32_t MASK_NF  = 0x7U << 29;   // nf field mask
static constexpr uint32_t EW16   = 0x00005000U;  // eew=101
static constexpr uint32_t EW32   = 0x00006000U;  // eew=110
static constexpr uint32_t EW64   = 0x00007000U;  // eew=111
static constexpr uint32_t EW128  = 0x10000000U;  // mew=1, eew=000
static constexpr uint32_t EW256  = 0x10005000U;  // mew=1, eew=101
static constexpr uint32_t EW512  = 0x10006000U;  // mew=1, eew=110
static constexpr uint32_t EW1024 = 0x10007000U;  // mew=1, eew=111

// Register-field match constants: encode a specific register number into a field.
static constexpr uint32_t MATCH_RD_RA  = 1U << 7;   // rd = x1 (ra)
static constexpr uint32_t MATCH_RS1_RA = 1U << 15;  // rs1 = x1 (ra)

// AMO ordering bits (bit 26 = aq, bit 25 = rl), like binutils OP_MASK_AQ/RL
static constexpr uint32_t MASK_RL   = 1U << 25; // release bit
static constexpr uint32_t MASK_AQ   = 1U << 26; // acquire bit
static constexpr uint32_t MASK_AQRL = MASK_AQ | MASK_RL; // both aq+rl bits

// Field mask constants (like binutils MASK_RS2 defined in riscv-opc.c).
// Used in all_insns[] to add extra match constraints for pseudo-instructions.
static constexpr uint32_t MASK_RD  = 0x1fU << 7;    // bits 11:7  (rd field)
static constexpr uint32_t MASK_RS1 = 0x1fU << 15;   // bits 19:15 (rs1 field)
static constexpr uint32_t MASK_RS2 = 0x1fU << 20;   // bits 24:20 (rs2 field)
static constexpr uint32_t MASK_IMM = 0xfffU << 20;  // bits 31:20 (I-type imm)
// Compressed instruction field masks
static constexpr uint32_t MASK_CRS2    = 0x1fU << 2;             // bits 6:2
static constexpr uint32_t MASK_CNZIMM6 = MASK_CRS2 | (1U << 12); // nzimm6 field

// match_<insn> and mask_<insn> for every instruction in encoding.h, so that a
// row whose name, match and mask all come from there is just INSN(code, ...).
enum : uint32_t {
  #define DECLARE_INSN(code, match, mask) match_##code = (match), mask_##code = (mask),
  #include "encoding.h"
  #undef DECLARE_INSN
};
#define INSN(code, fmt, ...) {#code, match_##code, mask_##code, fmt, __VA_ARGS__}

// Single flat opcode table (like binutils riscv_opcodes[]).
// Entry order determines disassembly priority (first = highest after reversal).
static const disasm_opcode_t all_insns[] = {
  // highest-priority exact matches
  {"unimp", uint32_t(MATCH_CSRRW|(CSR_CYCLE<<20)), 0xffffffff, ""},
  {"c.unimp", 0, 0xffff, ""},
  // prefetch_insns
  INSN(prefetch_r, "q"),
  INSN(prefetch_w, "q"),
  INSN(prefetch_i, "q"),
  INSN(pause, ""),
  // base_load_store_insns
  INSN(lb, "do"),
  INSN(lbu, "do"),
  INSN(lh, "do"),
  INSN(lhu, "do"),
  INSN(lw, "do"),
  INSN(sb, "tq"),
  INSN(sh, "tq"),
  INSN(sw, "tq"),
  // rv64_load_store_insns
  INSN(lwu, "do", BASE, RV64),
  // Zilsd: ld/sd on RV32 load and store an even/odd register pair
  INSN(ld, "do", EXT_ZILSD, IS_RV32),
  INSN(sd, "tq", EXT_ZILSD, IS_RV32),
  INSN(ld, "do", BASE, RV64),
  INSN(sd, "tq", BASE, RV64),
  // zacas64_insns: amocas.q is with the other AMOs below
  // zawrs_insns
  INSN(wrs_sto, "", EXT_ZAWRS),
  INSN(wrs_nto, "", EXT_ZAWRS),
  // zilx_insns: lxb/lxbu are pseudoinstructions for lxsb/lxsbu, so they come first
  {"lxb", MATCH_LXSB, MASK_LXSB, "d)s", EXT_ZILX},
  {"lxbu", MATCH_LXSBU, MASK_LXSBU, "d)s", EXT_ZILX},
  INSN(lxh, "d)s", EXT_ZILX),
  INSN(lxw, "d)s", EXT_ZILX),
  INSN(lxhu, "d)s", EXT_ZILX),
  INSN(lxsb, "d)s", EXT_ZILX),
  INSN(lxsh, "d)s", EXT_ZILX),
  INSN(lxsw, "d)s", EXT_ZILX),
  INSN(lxsbu, "d)s", EXT_ZILX),
  INSN(lxshu, "d)s", EXT_ZILX),
  INSN(lxd, "d)s", EXT_ZILX, RV64),
  INSN(lxwu, "d)s", EXT_ZILX, RV64),
  INSN(lxsd, "d)s", EXT_ZILX, RV64),
  INSN(lxswu, "d)s", EXT_ZILX, RV64),
  INSN(lxsuwb, "d)s", EXT_ZILX, RV64),
  INSN(lxsuwh, "d)s", EXT_ZILX, RV64),
  INSN(lxsuww, "d)s", EXT_ZILX, RV64),
  INSN(lxsuwd, "d)s", EXT_ZILX, RV64),
  INSN(lxsuwbu, "d)s", EXT_ZILX, RV64),
  INSN(lxsuwhu, "d)s", EXT_ZILX, RV64),
  INSN(lxsuwwu, "d)s", EXT_ZILX, RV64),
  // zicfilp_insns
  INSN(lpad, "u", EXT_ZICFILP),
  // jump_insns
  {"j", MATCH_JAL, MASK_JAL | MASK_RD, "a"},
  {"jal", MATCH_JAL | MATCH_RD_RA, MASK_JAL | MASK_RD, "a"},
  INSN(jal, "da"),
  {"ret", MATCH_JALR | MATCH_RS1_RA, MASK_JALR | MASK_RD | MASK_RS1 | MASK_IMM, ""},
  {"jr", MATCH_JALR, MASK_JALR | MASK_RD | MASK_IMM, "s"},
  {"jalr", MATCH_JALR | MATCH_RD_RA, MASK_JALR | MASK_RD | MASK_IMM, "s"},
  INSN(jalr, "dsj"),
  // branch_insns
  {"beqz", MATCH_BEQ, MASK_BEQ | MASK_RS2, "sp"},
  {"bnez", MATCH_BNE, MASK_BNE | MASK_RS2, "sp"},
  {"bltz", MATCH_BLT, MASK_BLT | MASK_RS2, "sp"},
  {"bgez", MATCH_BGE, MASK_BGE | MASK_RS2, "sp"},
  INSN(beq, "stp"),
  INSN(bne, "stp"),
  INSN(blt, "stp"),
  INSN(bge, "stp"),
  INSN(bltu, "stp"),
  INSN(bgeu, "stp"),
  // utype_insns
  INSN(lui, "du"),
  INSN(auipc, "du"),
  // base_int_insns
  // nop: addi x0,x0,0
  {"nop", MATCH_ADDI, MASK_ADDI | MASK_RD | MASK_RS1 | MASK_IMM, ""},
  // li: addi rd, x0, imm  (mask_rs1 = 0xf8000 locks rs1=0)
  {"li", MATCH_ADDI, MASK_ADDI | MASK_RS1, "dj"},
  // mv: addi rd, rs1, 0  (mask_imm locks imm=0)
  {"mv", MATCH_ADDI, MASK_ADDI | MASK_IMM, "ds"},
  INSN(addi, "dsj"),
  INSN(slti, "dsj"),
  // seqz: sltiu rd, rs1, 1
  {"seqz", MATCH_SLTIU | (1u << 20), MASK_SLTIU | MASK_IMM, "ds"},
  INSN(sltiu, "dsj"),
  // not: xori rd, rs1, -1  (imm=0xfff=-1)
  {"not", MATCH_XORI | MASK_IMM, MASK_XORI | MASK_IMM, "ds"},
  INSN(xori, "dsj"),
  INSN(slli, "ds~"),
  INSN(srli, "ds~"),
  INSN(srai, "ds~"),
  INSN(ori, "dsj"),
  INSN(andi, "dsj"),
  INSN(add, "dst"),
  INSN(sub, "dst"),
  INSN(sll, "dst"),
  INSN(slt, "dst"),
  // snez: sltu rd, x0, rs2  (mask_rs1 locks rs1=0)
  {"snez", MATCH_SLTU, MASK_SLTU | MASK_RS1, "dt"},
  INSN(sltu, "dst"),
  INSN(xor, "dst"),
  INSN(srl, "dst"),
  INSN(sra, "dst"),
  INSN(or, "dst"),
  INSN(and, "dst"),
  // rv64_int_insns
  // sext.w: addiw rd, rs1, 0
  {"sext.w", MATCH_ADDIW, MASK_ADDIW | MASK_IMM, "ds", BASE, RV64},
  INSN(addiw, "dsj", BASE, RV64),
  INSN(slliw, "dsZ", BASE, RV64),
  INSN(srliw, "dsZ", BASE, RV64),
  INSN(sraiw, "dsZ", BASE, RV64),
  INSN(addw, "dst", BASE, RV64),
  INSN(subw, "dst", BASE, RV64),
  INSN(sllw, "dst", BASE, RV64),
  INSN(srlw, "dst", BASE, RV64),
  INSN(sraw, "dst", BASE, RV64),
  // system_insns
  INSN(ecall, ""),
  INSN(ebreak, ""),
  INSN(mret, ""),
  INSN(dret, ""),
  INSN(mnret, "", EXT_SMRNMI),
  INSN(wfi, ""),
  // fence.tso is fm=1000 with pred=succ=rw; rs1 and rd are ignored like FENCE's
  {"fence.tso", 0x8330000f, 0xfff0707f, ""},
  INSN(fence, "I"),
  INSN(fence_i, ""),
  // CSR pseudo-instructions (more specific masks first)
  {"csrr", MATCH_CSRRS, MASK_CSRRS | MASK_RS1, "dE"},
  {"csrw", MATCH_CSRRW, MASK_CSRRW | MASK_RD, "Es"},
  {"csrs", MATCH_CSRRS, MASK_CSRRS | MASK_RD, "Es"},
  {"csrc", MATCH_CSRRC, MASK_CSRRC | MASK_RD, "Es"},
  {"csrwi", MATCH_CSRRWI, MASK_CSRRWI | MASK_RD, "Ez"},
  {"csrsi", MATCH_CSRRSI, MASK_CSRRSI | MASK_RD, "Ez"},
  {"csrci", MATCH_CSRRCI, MASK_CSRRCI | MASK_RD, "Ez"},
  INSN(csrrw, "dEs"),
  INSN(csrrs, "dEs"),
  INSN(csrrc, "dEs"),
  INSN(csrrwi, "dEz"),
  INSN(csrrsi, "dEz"),
  INSN(csrrci, "dEz"),
  // s_ext_insns
  INSN(sret, "", 'S'),
  INSN(sfence_vma, "st", 'S'),
  // m_ext_insns
  INSN(mul, "dst", 'M'),
  INSN(mulh, "dst", 'M'),
  INSN(mulhu, "dst", 'M'),
  INSN(mulhsu, "dst", 'M'),
  INSN(div, "dst", 'M'),
  INSN(divu, "dst", 'M'),
  INSN(rem, "dst", 'M'),
  INSN(remu, "dst", 'M'),
  // m_ext64_insns
  INSN(mulw, "dst", 'M', RV64),
  INSN(divw, "dst", 'M', RV64),
  INSN(divuw, "dst", 'M', RV64),
  INSN(remw, "dst", 'M', RV64),
  INSN(remuw, "dst", 'M', RV64),
  // zba_insns
  INSN(sh1add, "dst", EXT_ZBA),
  INSN(sh2add, "dst", EXT_ZBA),
  INSN(sh3add, "dst", EXT_ZBA),
  // zba64_insns
  INSN(slli_uw, "ds~", EXT_ZBA, RV64),
  // zext.w: add.uw rd, rs1, zero  (mask_rs2 locks rs2=0)
  {"zext.w", MATCH_ADD_UW, MASK_ADD_UW | MASK_RS2, "ds", EXT_ZBA, RV64},
  INSN(add_uw, "dst", EXT_ZBA, RV64),
  INSN(sh1add_uw, "dst", EXT_ZBA, RV64),
  INSN(sh2add_uw, "dst", EXT_ZBA, RV64),
  INSN(sh3add_uw, "dst", EXT_ZBA, RV64),
  // zbb_insns
  INSN(ror, "dst", EXT_ZBB),
  INSN(rol, "dst", EXT_ZBB),
  INSN(rori, "ds~", EXT_ZBB),
  INSN(ctz, "ds", EXT_ZBB),
  INSN(clz, "ds", EXT_ZBB),
  INSN(cpop, "ds", EXT_ZBB),
  INSN(min, "dst", EXT_ZBB),
  INSN(minu, "dst", EXT_ZBB),
  INSN(max, "dst", EXT_ZBB),
  INSN(maxu, "dst", EXT_ZBB),
  INSN(andn, "dst", EXT_ZBB),
  INSN(orn, "dst", EXT_ZBB),
  INSN(xnor, "dst", EXT_ZBB),
  INSN(sext_b, "ds", EXT_ZBB),
  INSN(sext_h, "ds", EXT_ZBB),
  INSN(orc_b, "ds", EXT_ZBB),
  // zbb64_insns
  INSN(rorw, "dst", EXT_ZBB, RV64),
  INSN(rolw, "dst", EXT_ZBB, RV64),
  INSN(roriw, "dsZ", EXT_ZBB, RV64),
  INSN(ctzw, "ds", EXT_ZBB, RV64),
  INSN(clzw, "ds", EXT_ZBB, RV64),
  INSN(cpopw, "ds", EXT_ZBB, RV64),
  // zext.h: two entries keyed on the actual XLEN (even in the non-strict
  // pass) — MATCH_PACK (RV32) and MATCH_PACKW (RV64)
  {"zext.h", MATCH_PACK, MASK_PACK | MASK_RS2, "ds", EXT_ZBB, IS_RV32},
  {"zext.h", MATCH_PACKW, MASK_PACKW | MASK_RS2, "ds", EXT_ZBB, IS_RV64},
  // zbc_insns
  INSN(clmul, "dst", EXT_ZBC),
  INSN(clmulh, "dst", EXT_ZBC),
  INSN(clmulr, "dst", EXT_ZBC),
  // zbs_insns
  INSN(bclr, "dst", EXT_ZBS),
  INSN(binv, "dst", EXT_ZBS),
  INSN(bset, "dst", EXT_ZBS),
  INSN(bext, "dst", EXT_ZBS),
  INSN(bclri, "ds~", EXT_ZBS),
  INSN(binvi, "ds~", EXT_ZBS),
  INSN(bseti, "ds~", EXT_ZBS),
  INSN(bexti, "ds~", EXT_ZBS),
  // zbkb_insns
  INSN(brev8, "ds", EXT_ZBKB),
  INSN(pack, "dst", EXT_ZBKB),
  INSN(packh, "dst", EXT_ZBKB),
  // zbkb64_insns
  INSN(packw, "dst", EXT_ZBKB, RV64),
  // zbkb32_insns
  INSN(zip, "ds", EXT_ZBKB, RV32),
  INSN(unzip, "ds", EXT_ZBKB, RV32),
  // rev8 (Zbb or Zbkb)
  INSN(rev8, "ds", ZBB_OR_ZBKB, RV64),
  {"rev8", MATCH_REV8_RV32, MASK_REV8_RV32, "ds", ZBB_OR_ZBKB, RV32},
  // zbkx_insns
  INSN(xperm4, "dst", EXT_ZBKX),
  INSN(xperm8, "dst", EXT_ZBKX),
  // svinval_insns
  INSN(sfence_w_inval, "", EXT_SVINVAL),
  INSN(sfence_inval_ir, "", EXT_SVINVAL),
  INSN(sinval_vma, "st", EXT_SVINVAL),
  INSN(hinval_vvma, "st", EXT_SVINVAL),
  INSN(hinval_gvma, "st", EXT_SVINVAL),
  // f_ext_insns
  INSN(flw, "Do", 'F'),
  INSN(fsw, "Tq", 'F'),
  INSN(fmv_w_x, "Ds", 'F'),
  INSN(fmv_x_w, "dS", 'F'),
  // f_or_zfinx_insns
  INSN(fadd_s, "DST", F_OR_ZFINX),
  INSN(fsub_s, "DST", F_OR_ZFINX),
  INSN(fmul_s, "DST", F_OR_ZFINX),
  INSN(fdiv_s, "DST", F_OR_ZFINX),
  INSN(fsqrt_s, "DS", F_OR_ZFINX),
  INSN(fmin_s, "DST", F_OR_ZFINX),
  INSN(fmax_s, "DST", F_OR_ZFINX),
  INSN(fmadd_s, "DSTR", F_OR_ZFINX),
  INSN(fmsub_s, "DSTR", F_OR_ZFINX),
  INSN(fnmadd_s, "DSTR", F_OR_ZFINX),
  INSN(fnmsub_s, "DSTR", F_OR_ZFINX),
  INSN(fsgnj_s, "DST", F_OR_ZFINX),
  INSN(fsgnjn_s, "DST", F_OR_ZFINX),
  INSN(fsgnjx_s, "DST", F_OR_ZFINX),
  INSN(fcvt_s_d, "DS", F_OR_ZFINX),
  INSN(fcvt_s_w, "Ds", F_OR_ZFINX),
  INSN(fcvt_s_wu, "Ds", F_OR_ZFINX),
  INSN(fcvt_w_s, "dS", F_OR_ZFINX),
  INSN(fcvt_wu_s, "dS", F_OR_ZFINX),
  INSN(fclass_s, "dS", F_OR_ZFINX),
  INSN(feq_s, "dST", F_OR_ZFINX),
  INSN(flt_s, "dST", F_OR_ZFINX),
  INSN(fle_s, "dST", F_OR_ZFINX),
  // f_or_zfinx64_insns
  INSN(fcvt_s_l, "Ds", F_OR_ZFINX, RV64),
  INSN(fcvt_s_lu, "Ds", F_OR_ZFINX, RV64),
  INSN(fcvt_l_s, "dS", F_OR_ZFINX, RV64),
  INSN(fcvt_lu_s, "dS", F_OR_ZFINX, RV64),
  // d_ext_insns
  INSN(fld, "Do", 'D'),
  INSN(fsd, "Tq", 'D'),
  // d_ext64_insns
  INSN(fmv_d_x, "Ds", 'D', RV64),
  INSN(fmv_x_d, "dS", 'D', RV64),
  // d_or_zdinx_insns
  INSN(fadd_d, "DST", D_OR_ZDINX),
  INSN(fsub_d, "DST", D_OR_ZDINX),
  INSN(fmul_d, "DST", D_OR_ZDINX),
  INSN(fdiv_d, "DST", D_OR_ZDINX),
  INSN(fsqrt_d, "DS", D_OR_ZDINX),
  INSN(fmin_d, "DST", D_OR_ZDINX),
  INSN(fmax_d, "DST", D_OR_ZDINX),
  INSN(fmadd_d, "DSTR", D_OR_ZDINX),
  INSN(fmsub_d, "DSTR", D_OR_ZDINX),
  INSN(fnmadd_d, "DSTR", D_OR_ZDINX),
  INSN(fnmsub_d, "DSTR", D_OR_ZDINX),
  INSN(fsgnj_d, "DST", D_OR_ZDINX),
  INSN(fsgnjn_d, "DST", D_OR_ZDINX),
  INSN(fsgnjx_d, "DST", D_OR_ZDINX),
  INSN(fcvt_d_s, "DS", D_OR_ZDINX),
  INSN(fcvt_d_w, "Ds", D_OR_ZDINX),
  INSN(fcvt_d_wu, "Ds", D_OR_ZDINX),
  INSN(fcvt_w_d, "dS", D_OR_ZDINX),
  INSN(fcvt_wu_d, "dS", D_OR_ZDINX),
  INSN(fclass_d, "dS", D_OR_ZDINX),
  INSN(feq_d, "dST", D_OR_ZDINX),
  INSN(flt_d, "dST", D_OR_ZDINX),
  INSN(fle_d, "dST", D_OR_ZDINX),
  // d_or_zdinx64_insns
  INSN(fcvt_d_l, "Ds", D_OR_ZDINX, RV64),
  INSN(fcvt_d_lu, "Ds", D_OR_ZDINX, RV64),
  INSN(fcvt_l_d, "dS", D_OR_ZDINX, RV64),
  INSN(fcvt_lu_d, "dS", D_OR_ZDINX, RV64),
  // zfa_insns
  INSN(fli_s, "DL", EXT_ZFA),
  INSN(fminm_s, "DST", EXT_ZFA),
  INSN(fmaxm_s, "DST", EXT_ZFA),
  INSN(fround_s, "DS", EXT_ZFA),
  INSN(froundnx_s, "DS", EXT_ZFA),
  INSN(fleq_s, "dST", EXT_ZFA),
  INSN(fltq_s, "dST", EXT_ZFA),
  // zfa_zfh_insns
  INSN(fli_h, "DL", EXT_ZFA, ANY_XLEN, ZFH_OR_ZVFH),
  INSN(fminm_h, "DST", EXT_ZFA, ANY_XLEN, ZFH_OR_ZVFH),
  INSN(fmaxm_h, "DST", EXT_ZFA, ANY_XLEN, ZFH_OR_ZVFH),
  INSN(fround_h, "DS", EXT_ZFA, ANY_XLEN, ZFH_OR_ZVFH),
  INSN(froundnx_h, "DS", EXT_ZFA, ANY_XLEN, ZFH_OR_ZVFH),
  INSN(fleq_h, "dST", EXT_ZFA, ANY_XLEN, ZFH_OR_ZVFH),
  INSN(fltq_h, "dST", EXT_ZFA, ANY_XLEN, ZFH_OR_ZVFH),
  // zfa_d_insns
  INSN(fli_d, "DL", EXT_ZFA, ANY_XLEN, 'D'),
  INSN(fminm_d, "DST", EXT_ZFA, ANY_XLEN, 'D'),
  INSN(fmaxm_d, "DST", EXT_ZFA, ANY_XLEN, 'D'),
  INSN(fround_d, "DS", EXT_ZFA, ANY_XLEN, 'D'),
  INSN(froundnx_d, "DS", EXT_ZFA, ANY_XLEN, 'D'),
  INSN(fleq_d, "dST", EXT_ZFA, ANY_XLEN, 'D'),
  INSN(fltq_d, "dST", EXT_ZFA, ANY_XLEN, 'D'),
  INSN(fcvtmod_w_d, "dSm", EXT_ZFA, ANY_XLEN, 'D'),
  // zfa_d32_insns
  INSN(fmvp_d_x, "Dst", EXT_ZFA, RV32, 'D'),
  INSN(fmvh_x_d, "dS", EXT_ZFA, RV32, 'D'),
  // zfa_q_insns
  INSN(fli_q, "DL", EXT_ZFA, ANY_XLEN, 'Q'),
  INSN(fminm_q, "DST", EXT_ZFA, ANY_XLEN, 'Q'),
  INSN(fmaxm_q, "DST", EXT_ZFA, ANY_XLEN, 'Q'),
  INSN(fround_q, "DS", EXT_ZFA, ANY_XLEN, 'Q'),
  INSN(froundnx_q, "DS", EXT_ZFA, ANY_XLEN, 'Q'),
  INSN(fleq_q, "dST", EXT_ZFA, ANY_XLEN, 'Q'),
  INSN(fltq_q, "dST", EXT_ZFA, ANY_XLEN, 'Q'),
  // zfa_q64_insns
  INSN(fmvp_q_x, "Dst", EXT_ZFA, RV64, 'Q'),
  INSN(fmvh_x_q, "dS", EXT_ZFA, RV64, 'Q'),
  // zfh_insns
  INSN(fadd_h, "DST", EXT_ZFH),
  INSN(fsub_h, "DST", EXT_ZFH),
  INSN(fmul_h, "DST", EXT_ZFH),
  INSN(fdiv_h, "DST", EXT_ZFH),
  INSN(fsqrt_h, "DS", EXT_ZFH),
  INSN(fmin_h, "DST", EXT_ZFH),
  INSN(fmax_h, "DST", EXT_ZFH),
  INSN(fmadd_h, "DSTR", EXT_ZFH),
  INSN(fmsub_h, "DSTR", EXT_ZFH),
  INSN(fnmadd_h, "DSTR", EXT_ZFH),
  INSN(fnmsub_h, "DSTR", EXT_ZFH),
  INSN(fsgnj_h, "DST", EXT_ZFH),
  INSN(fsgnjn_h, "DST", EXT_ZFH),
  INSN(fsgnjx_h, "DST", EXT_ZFH),
  INSN(fcvt_h_l, "Ds", EXT_ZFH, RV64),
  INSN(fcvt_h_lu, "Ds", EXT_ZFH, RV64),
  INSN(fcvt_h_w, "Ds", EXT_ZFH),
  INSN(fcvt_h_wu, "Ds", EXT_ZFH),
  INSN(fcvt_l_h, "dS", EXT_ZFH, RV64),
  INSN(fcvt_lu_h, "dS", EXT_ZFH, RV64),
  INSN(fcvt_w_h, "dS", EXT_ZFH),
  INSN(fcvt_wu_h, "dS", EXT_ZFH),
  INSN(fclass_h, "dS", EXT_ZFH),
  INSN(feq_h, "dST", EXT_ZFH),
  INSN(flt_h, "dST", EXT_ZFH),
  INSN(fle_h, "dST", EXT_ZFH),
  // zhinx_insns
  INSN(fadd_h, "dst", EXT_ZHINX),
  INSN(fsub_h, "dst", EXT_ZHINX),
  INSN(fmul_h, "dst", EXT_ZHINX),
  INSN(fdiv_h, "dst", EXT_ZHINX),
  INSN(fsqrt_h, "ds", EXT_ZHINX),
  INSN(fmin_h, "dst", EXT_ZHINX),
  INSN(fmax_h, "dst", EXT_ZHINX),
  INSN(fmadd_h, "dstr", EXT_ZHINX),
  INSN(fmsub_h, "dstr", EXT_ZHINX),
  INSN(fnmadd_h, "dstr", EXT_ZHINX),
  INSN(fnmsub_h, "dstr", EXT_ZHINX),
  INSN(fsgnj_h, "dst", EXT_ZHINX),
  INSN(fsgnjn_h, "dst", EXT_ZHINX),
  INSN(fsgnjx_h, "dst", EXT_ZHINX),
  INSN(fcvt_h_l, "ds", EXT_ZHINX, RV64),
  INSN(fcvt_h_lu, "ds", EXT_ZHINX, RV64),
  INSN(fcvt_h_w, "ds", EXT_ZHINX),
  INSN(fcvt_h_wu, "ds", EXT_ZHINX),
  INSN(fcvt_l_h, "ds", EXT_ZHINX, RV64),
  INSN(fcvt_lu_h, "ds", EXT_ZHINX, RV64),
  INSN(fcvt_w_h, "ds", EXT_ZHINX),
  INSN(fcvt_wu_h, "ds", EXT_ZHINX),
  INSN(fclass_h, "ds", EXT_ZHINX),
  INSN(feq_h, "dst", EXT_ZHINX),
  INSN(flt_h, "dst", EXT_ZHINX),
  INSN(fle_h, "dst", EXT_ZHINX),
  // zfhmin_insns
  INSN(fcvt_h_s, "DS", EXT_ZFHMIN),
  INSN(fcvt_h_d, "DS", EXT_ZFHMIN),
  INSN(fcvt_h_q, "DS", EXT_ZFHMIN, ANY_XLEN, 'Q'),
  INSN(fcvt_s_h, "DS", EXT_ZFHMIN),
  INSN(fcvt_d_h, "DS", EXT_ZFHMIN),
  INSN(fcvt_q_h, "DS", EXT_ZFHMIN, ANY_XLEN, 'Q'),
  // zfh_move_insns
  INSN(flh, "Do", EXT_INTERNAL_ZFH_MOVE),
  INSN(fsh, "Tq", EXT_INTERNAL_ZFH_MOVE),
  INSN(fmv_h_x, "Ds", EXT_INTERNAL_ZFH_MOVE),
  INSN(fmv_x_h, "dS", EXT_INTERNAL_ZFH_MOVE),
  // zhinxmin_insns
  INSN(fcvt_h_s, "ds", EXT_ZHINXMIN),
  INSN(fcvt_h_d, "ds", EXT_ZHINXMIN),
  INSN(fcvt_s_h, "ds", EXT_ZHINXMIN),
  INSN(fcvt_d_h, "ds", EXT_ZHINXMIN),
  // zibi_insns
  INSN(beqi, "s>p", EXT_ZIBI),
  INSN(bnei, "s>p", EXT_ZIBI),
  // q_ext_insns
  INSN(flq, "Do", 'Q'),
  INSN(fsq, "Tq", 'Q'),
  INSN(fadd_q, "DST", 'Q'),
  INSN(fsub_q, "DST", 'Q'),
  INSN(fmul_q, "DST", 'Q'),
  INSN(fdiv_q, "DST", 'Q'),
  INSN(fsqrt_q, "DS", 'Q'),
  INSN(fmin_q, "DST", 'Q'),
  INSN(fmax_q, "DST", 'Q'),
  INSN(fmadd_q, "DSTR", 'Q'),
  INSN(fmsub_q, "DSTR", 'Q'),
  INSN(fnmadd_q, "DSTR", 'Q'),
  INSN(fnmsub_q, "DSTR", 'Q'),
  INSN(fsgnj_q, "DST", 'Q'),
  INSN(fsgnjn_q, "DST", 'Q'),
  INSN(fsgnjx_q, "DST", 'Q'),
  INSN(fcvt_s_q, "DS", 'Q'),
  INSN(fcvt_d_q, "DS", 'Q'),
  INSN(fcvt_q_s, "DS", 'Q'),
  INSN(fcvt_q_d, "DS", 'Q'),
  INSN(fcvt_q_l, "Ds", 'Q', RV64),
  INSN(fcvt_q_lu, "Ds", 'Q', RV64),
  INSN(fcvt_q_w, "Ds", 'Q'),
  INSN(fcvt_q_wu, "Ds", 'Q'),
  INSN(fcvt_l_q, "dS", 'Q', RV64),
  INSN(fcvt_lu_q, "dS", 'Q', RV64),
  INSN(fcvt_w_q, "dS", 'Q'),
  INSN(fcvt_wu_q, "dS", 'Q'),
  INSN(fclass_q, "dS", 'Q'),
  INSN(feq_q, "dST", 'Q'),
  INSN(flt_q, "dST", 'Q'),
  INSN(fle_q, "dST", 'Q'),
  // zfbfmin_insns
  INSN(fcvt_bf16_s, "DS", EXT_ZFBFMIN),
  INSN(fcvt_s_bf16, "DS", EXT_ZFBFMIN),
  // h_ext_insns
  INSN(hlv_b, "d(", 'H'),
  INSN(hlv_bu, "d(", 'H'),
  INSN(hlv_h, "d(", 'H'),
  INSN(hlv_hu, "d(", 'H'),
  INSN(hlv_w, "d(", 'H'),
  INSN(hlv_wu, "d(", 'H', RV64),
  INSN(hlv_d, "d(", 'H', RV64),
  INSN(hlvx_hu, "d(", 'H'),
  INSN(hlvx_wu, "d(", 'H'),
  INSN(hsv_b, "t(", 'H'),
  INSN(hsv_h, "t(", 'H'),
  INSN(hsv_w, "t(", 'H'),
  INSN(hsv_d, "t(", 'H', RV64),
  INSN(hfence_gvma, "st", 'H'),
  INSN(hfence_vvma, "st", 'H'),
  // zca_insns
  {"c.ebreak", MATCH_C_ADD, MASK_C_ADD | MASK_RD | MASK_CRS2, "", EXT_ZCA},
  {"c.ret", MATCH_C_JR | 0x80u, MASK_C_JR | MASK_RD | MASK_CNZIMM6, "", EXT_ZCA},
  {"c.jr", MATCH_C_JR, MASK_C_JR | MASK_CNZIMM6, "e", EXT_ZCA},
  {"c.jalr", MATCH_C_JALR, MASK_C_JALR | MASK_CNZIMM6, "e", EXT_ZCA},
  {"c.nop", MATCH_C_ADDI, MASK_C_ADDI | MASK_RD | MASK_CNZIMM6, "", EXT_ZCA},
  {"c.addi16sp", MATCH_C_ADDI16SP, MASK_C_ADDI16SP | MASK_RD, "Nx", EXT_ZCA},
  INSN(c_addi4spn, "JNn", EXT_ZCA),
  INSN(c_li, "di", EXT_ZCA),
  INSN(c_lui, "db", EXT_ZCA),
  INSN(c_addi, "di", EXT_ZCA),
  INSN(c_slli, "eh", EXT_ZCA),
  INSN(c_srli, "Hh", EXT_ZCA),
  INSN(c_srai, "Hh", EXT_ZCA),
  INSN(c_andi, "Hi", EXT_ZCA),
  INSN(c_mv, "df", EXT_ZCA),
  INSN(c_add, "df", EXT_ZCA),
  INSN(c_sub, "HJ", EXT_ZCA),
  INSN(c_and, "HJ", EXT_ZCA),
  INSN(c_or, "HJ", EXT_ZCA),
  INSN(c_xor, "HJ", EXT_ZCA),
  INSN(c_lwsp, "d@", EXT_ZCA),
  INSN(c_swsp, "f_", EXT_ZCA),
  INSN(c_lw, "Jc", EXT_ZCA),
  INSN(c_sw, "Jc", EXT_ZCA),
  INSN(c_beqz, "Hy", EXT_ZCA),
  INSN(c_bnez, "Hy", EXT_ZCA),
  INSN(c_j, "w", EXT_ZCA),
  // zca32_insns
  INSN(c_jal, "w", EXT_ZCA, IS_RV32),
  // zca_not32_insns
  INSN(c_addiw, "di", EXT_ZCA, IS_RV64),
  // zca64_insns
  INSN(c_addw, "HJ", EXT_ZCA, RV64),
  INSN(c_subw, "HJ", EXT_ZCA, RV64),
  // zca_ld_insns
  INSN(c_ld, "Jv", EXT_ZCA, ANY_XLEN, IS_RV64_OR_ZCLSD),
  INSN(c_ldsp, "dM", EXT_ZCA, ANY_XLEN, IS_RV64_OR_ZCLSD),
  INSN(c_sd, "Jv", EXT_ZCA, ANY_XLEN, IS_RV64_OR_ZCLSD),
  INSN(c_sdsp, "fg", EXT_ZCA, ANY_XLEN, IS_RV64_OR_ZCLSD),
  // zcd_insns
  INSN(c_fld, "#v", EXT_ZCD),
  INSN(c_fldsp, "DM", EXT_ZCD),
  INSN(c_fsd, "#v", EXT_ZCD),
  INSN(c_fsdsp, "Fg", EXT_ZCD),
  // zcf_insns
  INSN(c_flw, "#c", EXT_ZCF),
  INSN(c_flwsp, "D@", EXT_ZCF),
  INSN(c_fsw, "#c", EXT_ZCF),
  INSN(c_fswsp, "F_", EXT_ZCF),
  // zcb_insns
  INSN(c_zext_b, "H", EXT_ZCB),
  INSN(c_sext_b, "H", EXT_ZCB),
  INSN(c_zext_h, "H", EXT_ZCB),
  INSN(c_sext_h, "H", EXT_ZCB),
  INSN(c_not, "H", EXT_ZCB),
  INSN(c_mul, "HJ", EXT_ZCB),
  INSN(c_lbu, "J*", EXT_ZCB),
  INSN(c_lhu, "J/", EXT_ZCB),
  INSN(c_lh, "J/", EXT_ZCB),
  INSN(c_sb, "J*", EXT_ZCB),
  INSN(c_sh, "J/", EXT_ZCB),
  // zcb64_insns
  INSN(c_zext_w, "H", EXT_ZCB, RV64),
  // zcmp32_insns: rlist 0-3 are reserved, so the rows match rlist 4-15 only
  {"cm.push", MATCH_CM_PUSH | 0x40u, MASK_CM_PUSH | 0xc0u, "!2", EXT_ZCMP, IS_RV32},  // rlist 4-7
  {"cm.push", MATCH_CM_PUSH | 0x80u, MASK_CM_PUSH | 0x80u, "!2", EXT_ZCMP, IS_RV32},  // rlist 8-15
  {"cm.pop", MATCH_CM_POP | 0x40u, MASK_CM_POP | 0xc0u, "!3", EXT_ZCMP, IS_RV32},  // rlist 4-7
  {"cm.pop", MATCH_CM_POP | 0x80u, MASK_CM_POP | 0x80u, "!3", EXT_ZCMP, IS_RV32},  // rlist 8-15
  {"cm.popret", MATCH_CM_POPRET | 0x40u, MASK_CM_POPRET | 0xc0u, "!3", EXT_ZCMP, IS_RV32},  // rlist 4-7
  {"cm.popret", MATCH_CM_POPRET | 0x80u, MASK_CM_POPRET | 0x80u, "!3", EXT_ZCMP, IS_RV32},  // rlist 8-15
  {"cm.popretz", MATCH_CM_POPRETZ | 0x40u, MASK_CM_POPRETZ | 0xc0u, "!3", EXT_ZCMP, IS_RV32},  // rlist 4-7
  {"cm.popretz", MATCH_CM_POPRETZ | 0x80u, MASK_CM_POPRETZ | 0x80u, "!3", EXT_ZCMP, IS_RV32},  // rlist 8-15
  // zcmp64_insns
  {"cm.push", MATCH_CM_PUSH | 0x40u, MASK_CM_PUSH | 0xc0u, "!4", EXT_ZCMP, IS_RV64},  // rlist 4-7
  {"cm.push", MATCH_CM_PUSH | 0x80u, MASK_CM_PUSH | 0x80u, "!4", EXT_ZCMP, IS_RV64},  // rlist 8-15
  {"cm.pop", MATCH_CM_POP | 0x40u, MASK_CM_POP | 0xc0u, "!8", EXT_ZCMP, IS_RV64},  // rlist 4-7
  {"cm.pop", MATCH_CM_POP | 0x80u, MASK_CM_POP | 0x80u, "!8", EXT_ZCMP, IS_RV64},  // rlist 8-15
  {"cm.popret", MATCH_CM_POPRET | 0x40u, MASK_CM_POPRET | 0xc0u, "!8", EXT_ZCMP, IS_RV64},  // rlist 4-7
  {"cm.popret", MATCH_CM_POPRET | 0x80u, MASK_CM_POPRET | 0x80u, "!8", EXT_ZCMP, IS_RV64},  // rlist 8-15
  {"cm.popretz", MATCH_CM_POPRETZ | 0x40u, MASK_CM_POPRETZ | 0xc0u, "!8", EXT_ZCMP, IS_RV64},  // rlist 4-7
  {"cm.popretz", MATCH_CM_POPRETZ | 0x80u, MASK_CM_POPRETZ | 0x80u, "!8", EXT_ZCMP, IS_RV64},  // rlist 8-15
  // zcmp_common_insns
  INSN(cm_mva01s, "VO", EXT_ZCMP),
  INSN(cm_mvsa01, "VO", EXT_ZCMP),
  // zcmt_insns
  {"cm.jt", MATCH_CM_JALT, MASK_CM_JALT | 0x380u, "1", EXT_ZCMT},
  INSN(cm_jalt, "1", EXT_ZCMT),
  // zmmul_insns
  INSN(mul, "dst", EXT_ZMMUL),
  INSN(mulh, "dst", EXT_ZMMUL),
  INSN(mulhu, "dst", EXT_ZMMUL),
  INSN(mulhsu, "dst", EXT_ZMMUL),
  // zmmul64_insns
  INSN(mulw, "dst", EXT_ZMMUL, RV64),
  // zicbom_insns
  INSN(cbo_clean, "(", EXT_ZICBOM),
  INSN(cbo_flush, "(", EXT_ZICBOM),
  INSN(cbo_inval, "(", EXT_ZICBOM),
  // zicboz_insns
  INSN(cbo_zero, "(", EXT_ZICBOZ),
  // zicond_insns
  INSN(czero_eqz, "dst", EXT_ZICOND),
  INSN(czero_nez, "dst", EXT_ZICOND),
  // zknd_zknde_insns
  // aes64ks1i is explicit (has rcon immediate)
  INSN(aes64ks2, "dst", ZKND_OR_ZKNE, RV64),
  // zknd64_insns
  INSN(aes64ds, "dst", EXT_ZKND, RV64),
  INSN(aes64dsm, "dst", EXT_ZKND, RV64),
  INSN(aes64im, "ds", EXT_ZKND, RV64),
  // zkne64_insns
  INSN(aes64es, "dst", EXT_ZKNE, RV64),
  INSN(aes64esm, "dst", EXT_ZKNE, RV64),
  // zknh_insns
  INSN(sha256sig0, "ds", EXT_ZKNH),
  INSN(sha256sig1, "ds", EXT_ZKNH),
  INSN(sha256sum0, "ds", EXT_ZKNH),
  INSN(sha256sum1, "ds", EXT_ZKNH),
  // zknh64_insns
  INSN(sha512sig0, "ds", EXT_ZKNH, RV64),
  INSN(sha512sig1, "ds", EXT_ZKNH, RV64),
  INSN(sha512sum0, "ds", EXT_ZKNH, RV64),
  INSN(sha512sum1, "ds", EXT_ZKNH, RV64),
  // zknh32_insns
  INSN(sha512sig0h, "dst", EXT_ZKNH, RV32),
  INSN(sha512sig0l, "dst", EXT_ZKNH, RV32),
  INSN(sha512sig1h, "dst", EXT_ZKNH, RV32),
  INSN(sha512sig1l, "dst", EXT_ZKNH, RV32),
  INSN(sha512sum0r, "dst", EXT_ZKNH, RV32),
  INSN(sha512sum1r, "dst", EXT_ZKNH, RV32),
  // zksed_insns
  INSN(sm4ed, "dst-", EXT_ZKSED),
  INSN(sm4ks, "dst-", EXT_ZKSED),
  // zksh_insns
  INSN(sm3p0, "ds", EXT_ZKSH),
  INSN(sm3p1, "ds", EXT_ZKSH),
  // zalasr_insns: <name>.aqrl (both aq and rl set) before the plain form
  {"lb.aqrl", MATCH_LB_AQ | MASK_AQRL, MASK_LB_AQ | MASK_AQRL, "d(", EXT_ZALASR},
  INSN(lb_aq, "d(", EXT_ZALASR),
  {"lh.aqrl", MATCH_LH_AQ | MASK_AQRL, MASK_LH_AQ | MASK_AQRL, "d(", EXT_ZALASR},
  INSN(lh_aq, "d(", EXT_ZALASR),
  {"lw.aqrl", MATCH_LW_AQ | MASK_AQRL, MASK_LW_AQ | MASK_AQRL, "d(", EXT_ZALASR},
  INSN(lw_aq, "d(", EXT_ZALASR),
  {"sb.aqrl", MATCH_SB_RL | MASK_AQRL, MASK_SB_RL | MASK_AQRL, "t(", EXT_ZALASR},
  INSN(sb_rl, "t(", EXT_ZALASR),
  {"sh.aqrl", MATCH_SH_RL | MASK_AQRL, MASK_SH_RL | MASK_AQRL, "t(", EXT_ZALASR},
  INSN(sh_rl, "t(", EXT_ZALASR),
  {"sw.aqrl", MATCH_SW_RL | MASK_AQRL, MASK_SW_RL | MASK_AQRL, "t(", EXT_ZALASR},
  INSN(sw_rl, "t(", EXT_ZALASR),
  {"ld.aqrl", MATCH_LD_AQ | MASK_AQRL, MASK_LD_AQ | MASK_AQRL, "d(", EXT_ZALASR, RV64},
  INSN(ld_aq, "d(", EXT_ZALASR, RV64),
  {"sd.aqrl", MATCH_SD_RL | MASK_AQRL, MASK_SD_RL | MASK_AQRL, "t(", EXT_ZALASR, RV64},
  INSN(sd_rl, "t(", EXT_ZALASR, RV64),
  // zicfiss_insns
  {"sspush", MATCH_SSPUSH_X1, MASK_SSPUSH_X1, "t", ZICFISS_ON},
  {"sspush", MATCH_SSPUSH_X5, MASK_SSPUSH_X5, "t", ZICFISS_ON},
  {"sspopchk", MATCH_SSPOPCHK_X1, MASK_SSPOPCHK_X1, "s", ZICFISS_ON},
  {"sspopchk", MATCH_SSPOPCHK_X5, MASK_SSPOPCHK_X5, "s", ZICFISS_ON},
  // ssrdp with rd=x0 is reserved and stays mop.r.28
  {"mop.r.28", MATCH_SSRDP, 0xffffffff, "ds", EXT_ZIMOP},
  INSN(ssrdp, "d", ZICFISS_ON),
  // zicfiss_zca_insns
  {"c.sspush", MATCH_C_SSPUSH_X1, MASK_C_SSPUSH_X1, "X", ZICFISS_ON, ANY_XLEN, EXT_ZCA},
  {"c.sspopchk", MATCH_C_SSPOPCHK_X5, MASK_C_SSPOPCHK_X5, "Y", ZICFISS_ON, ANY_XLEN, EXT_ZCA},
  // P-extension
  INSN(aadd, "dst", 'P', RV32),
  INSN(aaddu, "dst", 'P', RV32),
  INSN(asub, "dst", 'P', RV32),
  INSN(asubu, "dst", 'P', RV32),
  INSN(mseq, "dst", 'P', RV32),
  INSN(mslt, "dst", 'P', RV32),
  INSN(msltu, "dst", 'P', RV32),
  INSN(addd, "PQU", 'P'),
  INSN(subd, "PQU", 'P'),
  INSN(merge, "dst", 'P'),
  INSN(mvm, "dst", 'P'),
  INSN(mvmn, "dst", 'P'),
  INSN(nclip, "dQt", 'P'),
  INSN(nclipr, "dQt", 'P'),
  INSN(nclipu, "dQt", 'P'),
  INSN(nclipru, "dQt", 'P'),
  INSN(nsra, "dQt", 'P'),
  INSN(nsrar, "dQt", 'P'),
  INSN(nsrl, "dQt", 'P'),
  INSN(sadd, "dst", 'P', RV32),
  INSN(saddu, "dst", 'P', RV32),
  INSN(ssub, "dst", 'P', RV32),
  INSN(ssubu, "dst", 'P', RV32),
  INSN(ssh1sadd, "dst", 'P', RV32),
  INSN(ssha, "dst", 'P', RV32),
  INSN(sshar, "dst", 'P', RV32),
  INSN(sshl, "dst", 'P', RV32),
  INSN(sshlr, "dst", 'P', RV32),
  INSN(sha, "PQU", 'P'),
  INSN(shar, "PQU", 'P'),
  INSN(slx, "dst", 'P'),
  INSN(srx, "dst", 'P'),
  INSN(wadd, "Pst", 'P'),
  INSN(wadda, "Pst", 'P'),
  INSN(waddu, "Pst", 'P'),
  INSN(waddau, "Pst", 'P'),
  INSN(wsub, "Pst", 'P'),
  INSN(wsuba, "Pst", 'P'),
  INSN(wsubu, "Pst", 'P'),
  INSN(wsubau, "Pst", 'P'),
  INSN(wsll, "Pst", 'P'),
  INSN(wsla, "Pst", 'P'),
  INSN(wmul, "Pst", 'P'),
  INSN(wmulu, "Pst", 'P'),
  INSN(wmulsu, "Pst", 'P'),
  INSN(wmacc, "Pst", 'P'),
  INSN(wmaccu, "Pst", 'P'),
  INSN(wmaccsu, "Pst", 'P'),
  INSN(macc_h00, "dst", 'P', RV32),
  INSN(macc_h01, "dst", 'P', RV32),
  INSN(macc_h11, "dst", 'P', RV32),
  INSN(maccu_h00, "dst", 'P', RV32),
  INSN(maccu_h01, "dst", 'P', RV32),
  INSN(maccu_h11, "dst", 'P', RV32),
  INSN(maccsu_h00, "dst", 'P', RV32),
  INSN(maccsu_h11, "dst", 'P', RV32),
  INSN(mul_h00, "dst", 'P', RV32),
  INSN(mul_h01, "dst", 'P', RV32),
  INSN(mul_h11, "dst", 'P', RV32),
  INSN(mulu_h00, "dst", 'P', RV32),
  INSN(mulu_h01, "dst", 'P', RV32),
  INSN(mulu_h11, "dst", 'P', RV32),
  INSN(mulsu_h00, "dst", 'P', RV32),
  INSN(mulsu_h11, "dst", 'P', RV32),
  INSN(mulh_h0, "dst", 'P', RV32),
  INSN(mulh_h1, "dst", 'P', RV32),
  INSN(mulhsu_h0, "dst", 'P', RV32),
  INSN(mulhsu_h1, "dst", 'P', RV32),
  INSN(mulhr, "dst", 'P', RV32),
  INSN(mulhru, "dst", 'P', RV32),
  INSN(mulhrsu, "dst", 'P', RV32),
  INSN(mulq, "dst", 'P', RV32),
  INSN(mulqr, "dst", 'P', RV32),
  INSN(mhacc, "dst", 'P', RV32),
  INSN(mhaccu, "dst", 'P', RV32),
  INSN(mhaccsu, "dst", 'P', RV32),
  INSN(mhacc_h0, "dst", 'P', RV32),
  INSN(mhacc_h1, "dst", 'P', RV32),
  INSN(mhaccsu_h0, "dst", 'P', RV32),
  INSN(mhaccsu_h1, "dst", 'P', RV32),
  INSN(mhracc, "dst", 'P', RV32),
  INSN(mhraccu, "dst", 'P', RV32),
  INSN(mhraccsu, "dst", 'P', RV32),
  INSN(mqacc_h00, "dst", 'P', RV32),
  INSN(mqacc_h01, "dst", 'P', RV32),
  INSN(mqacc_h11, "dst", 'P', RV32),
  INSN(mqracc_h00, "dst", 'P', RV32),
  INSN(mqracc_h01, "dst", 'P', RV32),
  INSN(mqracc_h11, "dst", 'P', RV32),
  INSN(abs, "ds", 'P'),
  INSN(cls, "ds", 'P'),
  INSN(rev, "ds", 'P', RV64),
  INSN(rev16, "ds", 'P', RV64),
  {"rev", MATCH_REV_RV32, MASK_REV_RV32, "ds", 'P', STRICT_RV32},
  INSN(nclipi, "ds'", 'P'),
  INSN(nclipiu, "ds'", 'P'),
  INSN(nclipri, "ds'", 'P'),
  INSN(nclipriu, "ds'", 'P'),
  INSN(nsrai, "ds'", 'P'),
  INSN(nsrari, "ds'", 'P'),
  INSN(nsrli, "ds'", 'P'),
  INSN(sslai, "dsZ", 'P', RV32),
  INSN(wslli, "dsZ", 'P'),
  INSN(wslai, "dsZ", 'P'),
  INSN(sati, "dsZ", 'P', RV64),
  INSN(usati, "dsZ", 'P', RV64),
  INSN(srari, "dsZ", 'P', RV64),
  {"sati", MATCH_SATI_RV32, MASK_SATI_RV32, "dsZ", 'P', STRICT_RV32},
  {"usati", MATCH_USATI_RV32, MASK_USATI_RV32, "dsZ", 'P', STRICT_RV32},
  {"srari", MATCH_SRARI_RV32, MASK_SRARI_RV32, "dsZ", 'P', STRICT_RV32},
  INSN(paadd_b, "dst", 'P'),
  INSN(paadd_h, "dst", 'P'),
  INSN(paadd_db, "PQU", 'P'),
  INSN(paadd_dh, "PQU", 'P'),
  INSN(paadd_dw, "PQU", 'P'),
  INSN(paaddu_b, "dst", 'P'),
  INSN(paaddu_h, "dst", 'P'),
  INSN(paaddu_db, "PQU", 'P'),
  INSN(paaddu_dh, "PQU", 'P'),
  INSN(paaddu_dw, "PQU", 'P'),
  INSN(paas_hx, "dst", 'P'),
  INSN(paas_dhx, "PQU", 'P'),
  INSN(pabd_b, "dst", 'P'),
  INSN(pabd_h, "dst", 'P'),
  INSN(pabd_db, "PQU", 'P'),
  INSN(pabd_dh, "PQU", 'P'),
  INSN(pabdu_b, "dst", 'P'),
  INSN(pabdu_h, "dst", 'P'),
  INSN(pabdu_db, "PQU", 'P'),
  INSN(pabdu_dh, "PQU", 'P'),
  INSN(pabdsumu_b, "dst", 'P'),
  INSN(pabdsumau_b, "dst", 'P'),
  INSN(padd_b, "dst", 'P'),
  INSN(padd_h, "dst", 'P'),
  INSN(padd_bs, "dst", 'P'),
  INSN(padd_hs, "dst", 'P'),
  INSN(padd_db, "PQU", 'P'),
  INSN(padd_dh, "PQU", 'P'),
  INSN(padd_dw, "PQU", 'P'),
  INSN(padd_dbs, "PQt", 'P'),
  INSN(padd_dhs, "PQt", 'P'),
  INSN(padd_dws, "PQt", 'P'),
  INSN(pasub_b, "dst", 'P'),
  INSN(pasub_h, "dst", 'P'),
  INSN(pasub_db, "PQU", 'P'),
  INSN(pasub_dh, "PQU", 'P'),
  INSN(pasub_dw, "PQU", 'P'),
  INSN(pasubu_b, "dst", 'P'),
  INSN(pasubu_h, "dst", 'P'),
  INSN(pasubu_db, "PQU", 'P'),
  INSN(pasubu_dh, "PQU", 'P'),
  INSN(pasubu_dw, "PQU", 'P'),
  INSN(pasa_hx, "dst", 'P'),
  INSN(pasa_dhx, "PQU", 'P'),
  INSN(pas_hx, "dst", 'P'),
  INSN(pas_dhx, "PQU", 'P'),
  INSN(psadd_b, "dst", 'P'),
  INSN(psadd_h, "dst", 'P'),
  INSN(psadd_db, "PQU", 'P'),
  INSN(psadd_dh, "PQU", 'P'),
  INSN(psadd_dw, "PQU", 'P'),
  INSN(psaddu_b, "dst", 'P'),
  INSN(psaddu_h, "dst", 'P'),
  INSN(psaddu_db, "PQU", 'P'),
  INSN(psaddu_dh, "PQU", 'P'),
  INSN(psaddu_dw, "PQU", 'P'),
  INSN(psub_b, "dst", 'P'),
  INSN(psub_h, "dst", 'P'),
  INSN(psub_db, "PQU", 'P'),
  INSN(psub_dh, "PQU", 'P'),
  INSN(psub_dw, "PQU", 'P'),
  INSN(pssub_b, "dst", 'P'),
  INSN(pssub_h, "dst", 'P'),
  INSN(pssub_db, "PQU", 'P'),
  INSN(pssub_dh, "PQU", 'P'),
  INSN(pssub_dw, "PQU", 'P'),
  INSN(pssubu_b, "dst", 'P'),
  INSN(pssubu_h, "dst", 'P'),
  INSN(pssubu_db, "PQU", 'P'),
  INSN(pssubu_dh, "PQU", 'P'),
  INSN(pssubu_dw, "PQU", 'P'),
  INSN(psa_hx, "dst", 'P'),
  INSN(psa_dhx, "PQU", 'P'),
  INSN(psas_hx, "dst", 'P'),
  INSN(psas_dhx, "PQU", 'P'),
  INSN(pssa_hx, "dst", 'P'),
  INSN(pssa_dhx, "PQU", 'P'),
  INSN(pmax_b, "dst", 'P'),
  INSN(pmax_h, "dst", 'P'),
  INSN(pmax_db, "PQU", 'P'),
  INSN(pmax_dh, "PQU", 'P'),
  INSN(pmax_dw, "PQU", 'P'),
  INSN(pmaxu_b, "dst", 'P'),
  INSN(pmaxu_h, "dst", 'P'),
  INSN(pmaxu_db, "PQU", 'P'),
  INSN(pmaxu_dh, "PQU", 'P'),
  INSN(pmaxu_dw, "PQU", 'P'),
  INSN(pmin_b, "dst", 'P'),
  INSN(pmin_h, "dst", 'P'),
  INSN(pmin_db, "PQU", 'P'),
  INSN(pmin_dh, "PQU", 'P'),
  INSN(pmin_dw, "PQU", 'P'),
  INSN(pminu_b, "dst", 'P'),
  INSN(pminu_h, "dst", 'P'),
  INSN(pminu_db, "PQU", 'P'),
  INSN(pminu_dh, "PQU", 'P'),
  INSN(pminu_dw, "PQU", 'P'),
  INSN(pmseq_b, "dst", 'P'),
  INSN(pmseq_h, "dst", 'P'),
  INSN(pmseq_db, "PQU", 'P'),
  INSN(pmseq_dh, "PQU", 'P'),
  INSN(pmseq_dw, "PQU", 'P'),
  INSN(pmslt_b, "dst", 'P'),
  INSN(pmslt_h, "dst", 'P'),
  INSN(pmslt_db, "PQU", 'P'),
  INSN(pmslt_dh, "PQU", 'P'),
  INSN(pmslt_dw, "PQU", 'P'),
  INSN(pmsltu_b, "dst", 'P'),
  INSN(pmsltu_h, "dst", 'P'),
  INSN(pmsltu_db, "PQU", 'P'),
  INSN(pmsltu_dh, "PQU", 'P'),
  INSN(pmsltu_dw, "PQU", 'P'),
  INSN(psll_bs, "dst", 'P'),
  INSN(psll_hs, "dst", 'P'),
  INSN(psll_dbs, "PQt", 'P'),
  INSN(psll_dhs, "PQt", 'P'),
  INSN(psll_dws, "PQt", 'P'),
  INSN(psra_bs, "dst", 'P'),
  INSN(psra_hs, "dst", 'P'),
  INSN(psra_dbs, "PQt", 'P'),
  INSN(psra_dhs, "PQt", 'P'),
  INSN(psra_dws, "PQt", 'P'),
  INSN(psrl_bs, "dst", 'P'),
  INSN(psrl_hs, "dst", 'P'),
  INSN(psrl_dbs, "PQt", 'P'),
  INSN(psrl_dhs, "PQt", 'P'),
  INSN(psrl_dws, "PQt", 'P'),
  INSN(pssha_hs, "dst", 'P'),
  INSN(pssha_dhs, "PQt", 'P'),
  INSN(pssha_dws, "PQt", 'P'),
  INSN(psshar_hs, "dst", 'P'),
  INSN(psshar_dhs, "PQt", 'P'),
  INSN(psshar_dws, "PQt", 'P'),
  INSN(psshl_hs, "dst", 'P'),
  INSN(psshl_dhs, "PQt", 'P'),
  INSN(psshl_dws, "PQt", 'P'),
  INSN(psshlr_hs, "dst", 'P'),
  INSN(psshlr_dhs, "PQt", 'P'),
  INSN(psshlr_dws, "PQt", 'P'),
  INSN(psh1add_h, "dst", 'P'),
  INSN(psh1add_dh, "PQU", 'P'),
  INSN(psh1add_dw, "PQU", 'P'),
  INSN(pssh1sadd_h, "dst", 'P'),
  INSN(pssh1sadd_dh, "PQU", 'P'),
  INSN(pssh1sadd_dw, "PQU", 'P'),
  INSN(pnclip_bs, "dQt", 'P'),
  INSN(pnclip_hs, "dQt", 'P'),
  INSN(pnclipr_bs, "dQt", 'P'),
  INSN(pnclipr_hs, "dQt", 'P'),
  INSN(pnclipu_bs, "dQt", 'P'),
  INSN(pnclipu_hs, "dQt", 'P'),
  INSN(pnclipru_bs, "dQt", 'P'),
  INSN(pnclipru_hs, "dQt", 'P'),
  INSN(pnsra_bs, "dQt", 'P'),
  INSN(pnsra_hs, "dQt", 'P'),
  INSN(pnsrar_bs, "dQt", 'P'),
  INSN(pnsrar_hs, "dQt", 'P'),
  INSN(pnsrl_bs, "dQt", 'P'),
  INSN(pnsrl_hs, "dQt", 'P'),
  INSN(pwsll_bs, "Pst", 'P'),
  INSN(pwsll_hs, "Pst", 'P'),
  INSN(pwsla_bs, "Pst", 'P'),
  INSN(pwsla_hs, "Pst", 'P'),
  INSN(ppaire_b, "dst", 'P'),
  INSN(ppaire_h, "dst", 'P'),
  INSN(ppaire_db, "PQU", 'P'),
  INSN(ppaire_dh, "PQU", 'P'),
  INSN(ppaireo_b, "dst", 'P'),
  INSN(ppaireo_h, "dst", 'P'),
  INSN(ppaireo_db, "PQU", 'P'),
  INSN(ppaireo_dh, "PQU", 'P'),
  INSN(ppairo_b, "dst", 'P'),
  INSN(ppairo_h, "dst", 'P'),
  INSN(ppairo_db, "PQU", 'P'),
  INSN(ppairo_dh, "PQU", 'P'),
  INSN(ppairoe_b, "dst", 'P'),
  INSN(ppairoe_h, "dst", 'P'),
  INSN(ppairoe_db, "PQU", 'P'),
  INSN(ppairoe_dh, "PQU", 'P'),
  INSN(predsum_bs, "dst", 'P'),
  INSN(predsum_hs, "dst", 'P'),
  INSN(predsum_dbs, "dQt", 'P'),
  INSN(predsum_dhs, "dQt", 'P'),
  INSN(predsumu_bs, "dst", 'P'),
  INSN(predsumu_hs, "dst", 'P'),
  INSN(predsumu_dbs, "dQt", 'P'),
  INSN(predsumu_dhs, "dQt", 'P'),
  INSN(psabs_b, "ds", 'P'),
  INSN(psabs_h, "ds", 'P'),
  INSN(psabs_db, "PQ", 'P'),
  INSN(psabs_dh, "PQ", 'P'),
  INSN(psext_h_b, "ds", 'P'),
  INSN(psext_dh_b, "PQ", 'P'),
  INSN(psext_dw_b, "PQ", 'P'),
  INSN(psext_dw_h, "PQ", 'P'),
  INSN(pslli_b, "ds:", 'P'),
  INSN(pslli_h, "ds;", 'P'),
  INSN(pslli_db, "PQ:", 'P'),
  INSN(pslli_dh, "PQ;", 'P'),
  INSN(pslli_dw, "PQ<", 'P'),
  INSN(psrai_b, "ds:", 'P'),
  INSN(psrai_h, "ds;", 'P'),
  INSN(psrai_db, "PQ:", 'P'),
  INSN(psrai_dh, "PQ;", 'P'),
  INSN(psrai_dw, "PQ<", 'P'),
  INSN(psrli_b, "ds:", 'P'),
  INSN(psrli_h, "ds;", 'P'),
  INSN(psrli_db, "PQ:", 'P'),
  INSN(psrli_dh, "PQ;", 'P'),
  INSN(psrli_dw, "PQ<", 'P'),
  INSN(psrari_h, "ds;", 'P'),
  INSN(psrari_dh, "PQ;", 'P'),
  INSN(psrari_dw, "PQ<", 'P'),
  INSN(psati_h, "ds;", 'P'),
  INSN(psati_dh, "PQ;", 'P'),
  INSN(psati_dw, "PQ<", 'P'),
  INSN(pusati_h, "ds;", 'P'),
  INSN(pusati_dh, "PQ;", 'P'),
  INSN(pusati_dw, "PQ<", 'P'),
  INSN(psslai_h, "ds;", 'P'),
  INSN(psslai_dh, "PQ;", 'P'),
  INSN(psslai_dw, "PQ<", 'P'),
  INSN(pnclipi_b, "dQ;", 'P'),
  INSN(pnclipi_h, "dQ<", 'P'),
  INSN(pnclipiu_b, "dQ;", 'P'),
  INSN(pnclipiu_h, "dQ<", 'P'),
  INSN(pnclipri_b, "dQ;", 'P'),
  INSN(pnclipri_h, "dQ<", 'P'),
  INSN(pnclipriu_b, "dQ;", 'P'),
  INSN(pnclipriu_h, "dQ<", 'P'),
  INSN(pnsrai_b, "dQ;", 'P'),
  INSN(pnsrai_h, "dQ<", 'P'),
  INSN(pnsrari_b, "dQ;", 'P'),
  INSN(pnsrari_h, "dQ<", 'P'),
  INSN(pnsrli_b, "dQ;", 'P'),
  INSN(pnsrli_h, "dQ<", 'P'),
  INSN(pwslli_b, "Ps;", 'P'),
  INSN(pwslli_h, "Ps<", 'P'),
  INSN(pwslai_b, "Ps;", 'P'),
  INSN(pwslai_h, "Ps<", 'P'),
  INSN(pli_b, "d7", 'P'),
  INSN(pli_h, "d$", 'P'),
  INSN(pli_db, "P7", 'P'),
  INSN(pli_dh, "P$", 'P'),
  INSN(plui_h, "d%", 'P'),
  INSN(plui_dh, "P%", 'P'),
  INSN(pmul_h_b00, "dst", 'P'),
  INSN(pmul_h_b01, "dst", 'P'),
  INSN(pmul_h_b11, "dst", 'P'),
  INSN(pmulu_h_b00, "dst", 'P'),
  INSN(pmulu_h_b01, "dst", 'P'),
  INSN(pmulu_h_b11, "dst", 'P'),
  INSN(pmulsu_h_b00, "dst", 'P'),
  INSN(pmulsu_h_b11, "dst", 'P'),
  INSN(pmulh_h, "dst", 'P'),
  INSN(pmulhu_h, "dst", 'P'),
  INSN(pmulhsu_h, "dst", 'P'),
  INSN(pmulh_h_b0, "dst", 'P'),
  INSN(pmulh_h_b1, "dst", 'P'),
  INSN(pmulhsu_h_b0, "dst", 'P'),
  INSN(pmulhsu_h_b1, "dst", 'P'),
  INSN(pmulhr_h, "dst", 'P'),
  INSN(pmulhru_h, "dst", 'P'),
  INSN(pmulhrsu_h, "dst", 'P'),
  INSN(pmulq_h, "dst", 'P'),
  INSN(pmulqr_h, "dst", 'P'),
  INSN(pmhacc_h, "dst", 'P'),
  INSN(pmhaccu_h, "dst", 'P'),
  INSN(pmhaccsu_h, "dst", 'P'),
  INSN(pmhacc_h_b0, "dst", 'P'),
  INSN(pmhacc_h_b1, "dst", 'P'),
  INSN(pmhaccsu_h_b0, "dst", 'P'),
  INSN(pmhaccsu_h_b1, "dst", 'P'),
  INSN(pmhracc_h, "dst", 'P'),
  INSN(pmhraccu_h, "dst", 'P'),
  INSN(pmhraccsu_h, "dst", 'P'),
  INSN(pmq2add_h, "dst", 'P'),
  INSN(pmq2adda_h, "dst", 'P'),
  INSN(pmqr2add_h, "dst", 'P'),
  INSN(pmqr2adda_h, "dst", 'P'),
  INSN(pwadd_b, "Pst", 'P'),
  INSN(pwadd_h, "Pst", 'P'),
  INSN(pwaddu_b, "Pst", 'P'),
  INSN(pwaddu_h, "Pst", 'P'),
  INSN(pwadda_b, "Pst", 'P'),
  INSN(pwadda_h, "Pst", 'P'),
  INSN(pwaddau_b, "Pst", 'P'),
  INSN(pwaddau_h, "Pst", 'P'),
  INSN(pwsub_b, "Pst", 'P'),
  INSN(pwsub_h, "Pst", 'P'),
  INSN(pwsubu_b, "Pst", 'P'),
  INSN(pwsubu_h, "Pst", 'P'),
  INSN(pwsuba_b, "Pst", 'P'),
  INSN(pwsuba_h, "Pst", 'P'),
  INSN(pwsubau_b, "Pst", 'P'),
  INSN(pwsubau_h, "Pst", 'P'),
  INSN(pwmul_b, "Pst", 'P'),
  INSN(pwmul_h, "Pst", 'P'),
  INSN(pwmulu_b, "Pst", 'P'),
  INSN(pwmulu_h, "Pst", 'P'),
  INSN(pwmulsu_b, "Pst", 'P'),
  INSN(pwmulsu_h, "Pst", 'P'),
  INSN(pwmacc_h, "Pst", 'P'),
  INSN(pwmaccu_h, "Pst", 'P'),
  INSN(pwmaccsu_h, "Pst", 'P'),
  INSN(pm2add_h, "dst", 'P'),
  INSN(pm2add_hx, "dst", 'P'),
  INSN(pm2addu_h, "dst", 'P'),
  INSN(pm2addsu_h, "dst", 'P'),
  INSN(pm2adda_h, "dst", 'P'),
  INSN(pm2adda_hx, "dst", 'P'),
  INSN(pm2addau_h, "dst", 'P'),
  INSN(pm2addasu_h, "dst", 'P'),
  INSN(pm2sub_h, "dst", 'P'),
  INSN(pm2sub_hx, "dst", 'P'),
  INSN(pm2suba_h, "dst", 'P'),
  INSN(pm2suba_hx, "dst", 'P'),
  INSN(pm2sadd_h, "dst", 'P'),
  INSN(pm2sadd_hx, "dst", 'P'),
  INSN(pm2wadd_h, "Pst", 'P'),
  INSN(pm2wadd_hx, "Pst", 'P'),
  INSN(pm2waddu_h, "Pst", 'P'),
  INSN(pm2waddsu_h, "Pst", 'P'),
  INSN(pm2wadda_h, "Pst", 'P'),
  INSN(pm2wadda_hx, "Pst", 'P'),
  INSN(pm2waddau_h, "Pst", 'P'),
  INSN(pm2waddasu_h, "Pst", 'P'),
  INSN(pm2wsub_h, "Pst", 'P'),
  INSN(pm2wsub_hx, "Pst", 'P'),
  INSN(pm2wsuba_h, "Pst", 'P'),
  INSN(pm2wsuba_hx, "Pst", 'P'),
  INSN(pm4add_b, "dst", 'P'),
  INSN(pm4addu_b, "dst", 'P'),
  INSN(pm4addsu_b, "dst", 'P'),
  INSN(pm4adda_b, "dst", 'P'),
  INSN(pm4addau_b, "dst", 'P'),
  INSN(pm4addasu_b, "dst", 'P'),
  INSN(zip8p, "ds", 'P'),
  INSN(zip8hp, "ds", 'P'),
  INSN(unzip8p, "ds", 'P'),
  INSN(unzip8hp, "ds", 'P'),
  INSN(unzip16p, "ds", 'P'),
  INSN(unzip16hp, "ds", 'P'),
  INSN(wzip8p, "Ps", 'P'),
  INSN(wzip16p, "Ps", 'P'),
  INSN(mqwacc, "Pst", 'P'),
  INSN(mqrwacc, "Pst", 'P'),
  INSN(pmqwacc_h, "Pst", 'P'),
  INSN(pmqrwacc_h, "Pst", 'P'),
  INSN(absw, "ds", 'P', RV64),
  INSN(clsw, "ds", 'P', RV64),
  INSN(macc_w00, "dst", 'P', RV64),
  INSN(macc_w01, "dst", 'P', RV64),
  INSN(macc_w11, "dst", 'P', RV64),
  INSN(maccu_w00, "dst", 'P', RV64),
  INSN(maccu_w01, "dst", 'P', RV64),
  INSN(maccu_w11, "dst", 'P', RV64),
  INSN(maccsu_w00, "dst", 'P', RV64),
  INSN(maccsu_w11, "dst", 'P', RV64),
  INSN(mul_w00, "dst", 'P', RV64),
  INSN(mul_w01, "dst", 'P', RV64),
  INSN(mul_w11, "dst", 'P', RV64),
  INSN(mulu_w00, "dst", 'P', RV64),
  INSN(mulu_w01, "dst", 'P', RV64),
  INSN(mulu_w11, "dst", 'P', RV64),
  INSN(mulsu_w00, "dst", 'P', RV64),
  INSN(mulsu_w11, "dst", 'P', RV64),
  INSN(mqacc_w00, "dst", 'P', RV64),
  INSN(mqacc_w01, "dst", 'P', RV64),
  INSN(mqacc_w11, "dst", 'P', RV64),
  INSN(mqracc_w00, "dst", 'P', RV64),
  INSN(mqracc_w01, "dst", 'P', RV64),
  INSN(mqracc_w11, "dst", 'P', RV64),
  INSN(paadd_w, "dst", 'P', RV64),
  INSN(paaddu_w, "dst", 'P', RV64),
  INSN(paas_wx, "dst", 'P', RV64),
  INSN(padd_w, "dst", 'P', RV64),
  INSN(padd_ws, "dst", 'P', RV64),
  INSN(pasa_wx, "dst", 'P', RV64),
  INSN(pasub_w, "dst", 'P', RV64),
  INSN(pasubu_w, "dst", 'P', RV64),
  INSN(pas_wx, "dst", 'P', RV64),
  INSN(pmax_w, "dst", 'P', RV64),
  INSN(pmaxu_w, "dst", 'P', RV64),
  INSN(pmin_w, "dst", 'P', RV64),
  INSN(pminu_w, "dst", 'P', RV64),
  INSN(pmseq_w, "dst", 'P', RV64),
  INSN(pmslt_w, "dst", 'P', RV64),
  INSN(pmsltu_w, "dst", 'P', RV64),
  INSN(psadd_w, "dst", 'P', RV64),
  INSN(psaddu_w, "dst", 'P', RV64),
  INSN(psa_wx, "dst", 'P', RV64),
  INSN(psas_wx, "dst", 'P', RV64),
  INSN(pssa_wx, "dst", 'P', RV64),
  INSN(pssub_w, "dst", 'P', RV64),
  INSN(pssubu_w, "dst", 'P', RV64),
  INSN(psub_w, "dst", 'P', RV64),
  INSN(psh1add_w, "dst", 'P', RV64),
  INSN(pssh1sadd_w, "dst", 'P', RV64),
  INSN(psll_ws, "dst", 'P', RV64),
  INSN(psra_ws, "dst", 'P', RV64),
  INSN(psrl_ws, "dst", 'P', RV64),
  INSN(pssha_ws, "dst", 'P', RV64),
  INSN(psshar_ws, "dst", 'P', RV64),
  INSN(psshl_ws, "dst", 'P', RV64),
  INSN(psshlr_ws, "dst", 'P', RV64),
  INSN(shl, "dst", 'P', RV64),
  INSN(shlr, "dst", 'P', RV64),
  INSN(pnclipp_b, "dst", 'P', RV64),
  INSN(pnclipp_h, "dst", 'P', RV64),
  INSN(pnclipp_w, "dst", 'P', RV64),
  INSN(pnclipup_b, "dst", 'P', RV64),
  INSN(pnclipup_h, "dst", 'P', RV64),
  INSN(pnclipup_w, "dst", 'P', RV64),
  INSN(ppaireo_w, "dst", 'P', RV64),
  INSN(ppairoe_w, "dst", 'P', RV64),
  INSN(ppairo_w, "dst", 'P', RV64),
  INSN(predsum_ws, "dst", 'P', RV64),
  INSN(predsumu_ws, "dst", 'P', RV64),
  INSN(pmul_w_h00, "dst", 'P', RV64),
  INSN(pmul_w_h01, "dst", 'P', RV64),
  INSN(pmul_w_h11, "dst", 'P', RV64),
  INSN(pmulu_w_h00, "dst", 'P', RV64),
  INSN(pmulu_w_h01, "dst", 'P', RV64),
  INSN(pmulu_w_h11, "dst", 'P', RV64),
  INSN(pmulsu_w_h00, "dst", 'P', RV64),
  INSN(pmulsu_w_h11, "dst", 'P', RV64),
  INSN(pmulh_w, "dst", 'P', RV64),
  INSN(pmulhu_w, "dst", 'P', RV64),
  INSN(pmulhsu_w, "dst", 'P', RV64),
  INSN(pmulh_w_h0, "dst", 'P', RV64),
  INSN(pmulh_w_h1, "dst", 'P', RV64),
  INSN(pmulhsu_w_h0, "dst", 'P', RV64),
  INSN(pmulhsu_w_h1, "dst", 'P', RV64),
  INSN(pmulhr_w, "dst", 'P', RV64),
  INSN(pmulhru_w, "dst", 'P', RV64),
  INSN(pmulhrsu_w, "dst", 'P', RV64),
  INSN(pmulq_w, "dst", 'P', RV64),
  INSN(pmulqr_w, "dst", 'P', RV64),
  INSN(pmacc_w_h00, "dst", 'P', RV64),
  INSN(pmacc_w_h01, "dst", 'P', RV64),
  INSN(pmacc_w_h11, "dst", 'P', RV64),
  INSN(pmaccu_w_h00, "dst", 'P', RV64),
  INSN(pmaccu_w_h01, "dst", 'P', RV64),
  INSN(pmaccu_w_h11, "dst", 'P', RV64),
  INSN(pmaccsu_w_h00, "dst", 'P', RV64),
  INSN(pmaccsu_w_h11, "dst", 'P', RV64),
  INSN(pmhacc_w, "dst", 'P', RV64),
  INSN(pmhaccu_w, "dst", 'P', RV64),
  INSN(pmhaccsu_w, "dst", 'P', RV64),
  INSN(pmhacc_w_h0, "dst", 'P', RV64),
  INSN(pmhacc_w_h1, "dst", 'P', RV64),
  INSN(pmhaccsu_w_h0, "dst", 'P', RV64),
  INSN(pmhaccsu_w_h1, "dst", 'P', RV64),
  INSN(pmhracc_w, "dst", 'P', RV64),
  INSN(pmhraccu_w, "dst", 'P', RV64),
  INSN(pmhraccsu_w, "dst", 'P', RV64),
  INSN(pmqacc_w_h00, "dst", 'P', RV64),
  INSN(pmqacc_w_h01, "dst", 'P', RV64),
  INSN(pmqacc_w_h11, "dst", 'P', RV64),
  INSN(pmqracc_w_h00, "dst", 'P', RV64),
  INSN(pmqracc_w_h01, "dst", 'P', RV64),
  INSN(pmqracc_w_h11, "dst", 'P', RV64),
  INSN(pmq2add_w, "dst", 'P', RV64),
  INSN(pmq2adda_w, "dst", 'P', RV64),
  INSN(pmqr2add_w, "dst", 'P', RV64),
  INSN(pmqr2adda_w, "dst", 'P', RV64),
  INSN(pm2add_w, "dst", 'P', RV64),
  INSN(pm2add_wx, "dst", 'P', RV64),
  INSN(pm2addu_w, "dst", 'P', RV64),
  INSN(pm2addsu_w, "dst", 'P', RV64),
  INSN(pm2adda_w, "dst", 'P', RV64),
  INSN(pm2adda_wx, "dst", 'P', RV64),
  INSN(pm2addau_w, "dst", 'P', RV64),
  INSN(pm2addasu_w, "dst", 'P', RV64),
  INSN(pm2sub_w, "dst", 'P', RV64),
  INSN(pm2sub_wx, "dst", 'P', RV64),
  INSN(pm2suba_w, "dst", 'P', RV64),
  INSN(pm2suba_wx, "dst", 'P', RV64),
  INSN(pm4add_h, "dst", 'P', RV64),
  INSN(pm4addu_h, "dst", 'P', RV64),
  INSN(pm4addsu_h, "dst", 'P', RV64),
  INSN(pm4adda_h, "dst", 'P', RV64),
  INSN(pm4addau_h, "dst", 'P', RV64),
  INSN(pm4addasu_h, "dst", 'P', RV64),
  INSN(psext_w_b, "ds", 'P', RV64),
  INSN(psext_w_h, "ds", 'P', RV64),
  INSN(zip16p, "ds", 'P', RV64),
  INSN(zip16hp, "ds", 'P', RV64),
  INSN(pslli_w, "ds<", 'P', RV64),
  INSN(psrai_w, "ds<", 'P', RV64),
  INSN(psrli_w, "ds<", 'P', RV64),
  INSN(psrari_w, "ds<", 'P', RV64),
  INSN(psati_w, "ds<", 'P', RV64),
  INSN(pusati_w, "ds<", 'P', RV64),
  INSN(psslai_w, "ds<", 'P', RV64),
  INSN(pli_w, "d$", 'P', RV64),
  INSN(plui_w, "d%", 'P', RV64),

  // AMO instructions (4 variants: base/.rl/.aq/.aqrl)
  // ZAAMO
  {"amoadd_w", MATCH_AMOADD_W, MASK_AMOADD_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoadd_w_rl", MATCH_AMOADD_W | MASK_RL, MASK_AMOADD_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoadd_w_aq", MATCH_AMOADD_W | MASK_AQ, MASK_AMOADD_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoadd_w_aqrl", MATCH_AMOADD_W | MASK_AQRL, MASK_AMOADD_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoswap_w", MATCH_AMOSWAP_W, MASK_AMOSWAP_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoswap_w_rl", MATCH_AMOSWAP_W | MASK_RL, MASK_AMOSWAP_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoswap_w_aq", MATCH_AMOSWAP_W | MASK_AQ, MASK_AMOSWAP_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoswap_w_aqrl", MATCH_AMOSWAP_W | MASK_AQRL, MASK_AMOSWAP_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoand_w", MATCH_AMOAND_W, MASK_AMOAND_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoand_w_rl", MATCH_AMOAND_W | MASK_RL, MASK_AMOAND_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoand_w_aq", MATCH_AMOAND_W | MASK_AQ, MASK_AMOAND_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoand_w_aqrl", MATCH_AMOAND_W | MASK_AQRL, MASK_AMOAND_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoor_w", MATCH_AMOOR_W, MASK_AMOOR_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoor_w_rl", MATCH_AMOOR_W | MASK_RL, MASK_AMOOR_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoor_w_aq", MATCH_AMOOR_W | MASK_AQ, MASK_AMOOR_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoor_w_aqrl", MATCH_AMOOR_W | MASK_AQRL, MASK_AMOOR_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoxor_w", MATCH_AMOXOR_W, MASK_AMOXOR_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoxor_w_rl", MATCH_AMOXOR_W | MASK_RL, MASK_AMOXOR_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoxor_w_aq", MATCH_AMOXOR_W | MASK_AQ, MASK_AMOXOR_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amoxor_w_aqrl", MATCH_AMOXOR_W | MASK_AQRL, MASK_AMOXOR_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomin_w", MATCH_AMOMIN_W, MASK_AMOMIN_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomin_w_rl", MATCH_AMOMIN_W | MASK_RL, MASK_AMOMIN_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomin_w_aq", MATCH_AMOMIN_W | MASK_AQ, MASK_AMOMIN_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomin_w_aqrl", MATCH_AMOMIN_W | MASK_AQRL, MASK_AMOMIN_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomax_w", MATCH_AMOMAX_W, MASK_AMOMAX_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomax_w_rl", MATCH_AMOMAX_W | MASK_RL, MASK_AMOMAX_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomax_w_aq", MATCH_AMOMAX_W | MASK_AQ, MASK_AMOMAX_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomax_w_aqrl", MATCH_AMOMAX_W | MASK_AQRL, MASK_AMOMAX_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amominu_w", MATCH_AMOMINU_W, MASK_AMOMINU_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amominu_w_rl", MATCH_AMOMINU_W | MASK_RL, MASK_AMOMINU_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amominu_w_aq", MATCH_AMOMINU_W | MASK_AQ, MASK_AMOMINU_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amominu_w_aqrl", MATCH_AMOMINU_W | MASK_AQRL, MASK_AMOMINU_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomaxu_w", MATCH_AMOMAXU_W, MASK_AMOMAXU_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomaxu_w_rl", MATCH_AMOMAXU_W | MASK_RL, MASK_AMOMAXU_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomaxu_w_aq", MATCH_AMOMAXU_W | MASK_AQ, MASK_AMOMAXU_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  {"amomaxu_w_aqrl", MATCH_AMOMAXU_W | MASK_AQRL, MASK_AMOMAXU_W | MASK_AQRL, "dt(", EXT_ZAAMO},
  // ZAAMO RV64
  {"amoadd_d", MATCH_AMOADD_D, MASK_AMOADD_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoadd_d_rl", MATCH_AMOADD_D | MASK_RL, MASK_AMOADD_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoadd_d_aq", MATCH_AMOADD_D | MASK_AQ, MASK_AMOADD_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoadd_d_aqrl", MATCH_AMOADD_D | MASK_AQRL, MASK_AMOADD_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoswap_d", MATCH_AMOSWAP_D, MASK_AMOSWAP_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoswap_d_rl", MATCH_AMOSWAP_D | MASK_RL, MASK_AMOSWAP_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoswap_d_aq", MATCH_AMOSWAP_D | MASK_AQ, MASK_AMOSWAP_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoswap_d_aqrl", MATCH_AMOSWAP_D | MASK_AQRL, MASK_AMOSWAP_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoand_d", MATCH_AMOAND_D, MASK_AMOAND_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoand_d_rl", MATCH_AMOAND_D | MASK_RL, MASK_AMOAND_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoand_d_aq", MATCH_AMOAND_D | MASK_AQ, MASK_AMOAND_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoand_d_aqrl", MATCH_AMOAND_D | MASK_AQRL, MASK_AMOAND_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoor_d", MATCH_AMOOR_D, MASK_AMOOR_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoor_d_rl", MATCH_AMOOR_D | MASK_RL, MASK_AMOOR_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoor_d_aq", MATCH_AMOOR_D | MASK_AQ, MASK_AMOOR_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoor_d_aqrl", MATCH_AMOOR_D | MASK_AQRL, MASK_AMOOR_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoxor_d", MATCH_AMOXOR_D, MASK_AMOXOR_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoxor_d_rl", MATCH_AMOXOR_D | MASK_RL, MASK_AMOXOR_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoxor_d_aq", MATCH_AMOXOR_D | MASK_AQ, MASK_AMOXOR_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amoxor_d_aqrl", MATCH_AMOXOR_D | MASK_AQRL, MASK_AMOXOR_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomin_d", MATCH_AMOMIN_D, MASK_AMOMIN_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomin_d_rl", MATCH_AMOMIN_D | MASK_RL, MASK_AMOMIN_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomin_d_aq", MATCH_AMOMIN_D | MASK_AQ, MASK_AMOMIN_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomin_d_aqrl", MATCH_AMOMIN_D | MASK_AQRL, MASK_AMOMIN_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomax_d", MATCH_AMOMAX_D, MASK_AMOMAX_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomax_d_rl", MATCH_AMOMAX_D | MASK_RL, MASK_AMOMAX_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomax_d_aq", MATCH_AMOMAX_D | MASK_AQ, MASK_AMOMAX_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomax_d_aqrl", MATCH_AMOMAX_D | MASK_AQRL, MASK_AMOMAX_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amominu_d", MATCH_AMOMINU_D, MASK_AMOMINU_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amominu_d_rl", MATCH_AMOMINU_D | MASK_RL, MASK_AMOMINU_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amominu_d_aq", MATCH_AMOMINU_D | MASK_AQ, MASK_AMOMINU_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amominu_d_aqrl", MATCH_AMOMINU_D | MASK_AQRL, MASK_AMOMINU_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomaxu_d", MATCH_AMOMAXU_D, MASK_AMOMAXU_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomaxu_d_rl", MATCH_AMOMAXU_D | MASK_RL, MASK_AMOMAXU_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomaxu_d_aq", MATCH_AMOMAXU_D | MASK_AQ, MASK_AMOMAXU_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  {"amomaxu_d_aqrl", MATCH_AMOMAXU_D | MASK_AQRL, MASK_AMOMAXU_D | MASK_AQRL, "dt(", EXT_ZAAMO, RV64},
  // ZALRSC
  {"lr_w", MATCH_LR_W, MASK_LR_W | MASK_AQRL, "d(", EXT_ZALRSC},
  {"lr_w_rl", MATCH_LR_W | MASK_RL, MASK_LR_W | MASK_AQRL, "d(", EXT_ZALRSC},
  {"lr_w_aq", MATCH_LR_W | MASK_AQ, MASK_LR_W | MASK_AQRL, "d(", EXT_ZALRSC},
  {"lr_w_aqrl", MATCH_LR_W | MASK_AQRL, MASK_LR_W | MASK_AQRL, "d(", EXT_ZALRSC},
  {"sc_w", MATCH_SC_W, MASK_SC_W | MASK_AQRL, "dt(", EXT_ZALRSC},
  {"sc_w_rl", MATCH_SC_W | MASK_RL, MASK_SC_W | MASK_AQRL, "dt(", EXT_ZALRSC},
  {"sc_w_aq", MATCH_SC_W | MASK_AQ, MASK_SC_W | MASK_AQRL, "dt(", EXT_ZALRSC},
  {"sc_w_aqrl", MATCH_SC_W | MASK_AQRL, MASK_SC_W | MASK_AQRL, "dt(", EXT_ZALRSC},
  // ZALRSC RV64
  {"lr_d", MATCH_LR_D, MASK_LR_D | MASK_AQRL, "d(", EXT_ZALRSC, RV64},
  {"lr_d_rl", MATCH_LR_D | MASK_RL, MASK_LR_D | MASK_AQRL, "d(", EXT_ZALRSC, RV64},
  {"lr_d_aq", MATCH_LR_D | MASK_AQ, MASK_LR_D | MASK_AQRL, "d(", EXT_ZALRSC, RV64},
  {"lr_d_aqrl", MATCH_LR_D | MASK_AQRL, MASK_LR_D | MASK_AQRL, "d(", EXT_ZALRSC, RV64},
  {"sc_d", MATCH_SC_D, MASK_SC_D | MASK_AQRL, "dt(", EXT_ZALRSC, RV64},
  {"sc_d_rl", MATCH_SC_D | MASK_RL, MASK_SC_D | MASK_AQRL, "dt(", EXT_ZALRSC, RV64},
  {"sc_d_aq", MATCH_SC_D | MASK_AQ, MASK_SC_D | MASK_AQRL, "dt(", EXT_ZALRSC, RV64},
  {"sc_d_aqrl", MATCH_SC_D | MASK_AQRL, MASK_SC_D | MASK_AQRL, "dt(", EXT_ZALRSC, RV64},
  // ZACAS
  {"amocas_w", MATCH_AMOCAS_W, MASK_AMOCAS_W | MASK_AQRL, "dt(", EXT_ZACAS},
  {"amocas_w_rl", MATCH_AMOCAS_W | MASK_RL, MASK_AMOCAS_W | MASK_AQRL, "dt(", EXT_ZACAS},
  {"amocas_w_aq", MATCH_AMOCAS_W | MASK_AQ, MASK_AMOCAS_W | MASK_AQRL, "dt(", EXT_ZACAS},
  {"amocas_w_aqrl", MATCH_AMOCAS_W | MASK_AQRL, MASK_AMOCAS_W | MASK_AQRL, "dt(", EXT_ZACAS},
  {"amocas_d", MATCH_AMOCAS_D, MASK_AMOCAS_D | MASK_AQRL, "dt(", EXT_ZACAS},
  {"amocas_d_rl", MATCH_AMOCAS_D | MASK_RL, MASK_AMOCAS_D | MASK_AQRL, "dt(", EXT_ZACAS},
  {"amocas_d_aq", MATCH_AMOCAS_D | MASK_AQ, MASK_AMOCAS_D | MASK_AQRL, "dt(", EXT_ZACAS},
  {"amocas_d_aqrl", MATCH_AMOCAS_D | MASK_AQRL, MASK_AMOCAS_D | MASK_AQRL, "dt(", EXT_ZACAS},
  {"amocas_q", MATCH_AMOCAS_Q, MASK_AMOCAS_Q | MASK_AQRL, "dt(", EXT_ZACAS, RV64},
  {"amocas_q_rl", MATCH_AMOCAS_Q | MASK_RL, MASK_AMOCAS_Q | MASK_AQRL, "dt(", EXT_ZACAS, RV64},
  {"amocas_q_aq", MATCH_AMOCAS_Q | MASK_AQ, MASK_AMOCAS_Q | MASK_AQRL, "dt(", EXT_ZACAS, RV64},
  {"amocas_q_aqrl", MATCH_AMOCAS_Q | MASK_AQRL, MASK_AMOCAS_Q | MASK_AQRL, "dt(", EXT_ZACAS, RV64},
  // ZABHA
  {"amoadd_b", MATCH_AMOADD_B, MASK_AMOADD_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoadd_b_rl", MATCH_AMOADD_B | MASK_RL, MASK_AMOADD_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoadd_b_aq", MATCH_AMOADD_B | MASK_AQ, MASK_AMOADD_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoadd_b_aqrl", MATCH_AMOADD_B | MASK_AQRL, MASK_AMOADD_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoswap_b", MATCH_AMOSWAP_B, MASK_AMOSWAP_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoswap_b_rl", MATCH_AMOSWAP_B | MASK_RL, MASK_AMOSWAP_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoswap_b_aq", MATCH_AMOSWAP_B | MASK_AQ, MASK_AMOSWAP_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoswap_b_aqrl", MATCH_AMOSWAP_B | MASK_AQRL, MASK_AMOSWAP_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoand_b", MATCH_AMOAND_B, MASK_AMOAND_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoand_b_rl", MATCH_AMOAND_B | MASK_RL, MASK_AMOAND_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoand_b_aq", MATCH_AMOAND_B | MASK_AQ, MASK_AMOAND_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoand_b_aqrl", MATCH_AMOAND_B | MASK_AQRL, MASK_AMOAND_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoor_b", MATCH_AMOOR_B, MASK_AMOOR_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoor_b_rl", MATCH_AMOOR_B | MASK_RL, MASK_AMOOR_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoor_b_aq", MATCH_AMOOR_B | MASK_AQ, MASK_AMOOR_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoor_b_aqrl", MATCH_AMOOR_B | MASK_AQRL, MASK_AMOOR_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoxor_b", MATCH_AMOXOR_B, MASK_AMOXOR_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoxor_b_rl", MATCH_AMOXOR_B | MASK_RL, MASK_AMOXOR_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoxor_b_aq", MATCH_AMOXOR_B | MASK_AQ, MASK_AMOXOR_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoxor_b_aqrl", MATCH_AMOXOR_B | MASK_AQRL, MASK_AMOXOR_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomin_b", MATCH_AMOMIN_B, MASK_AMOMIN_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomin_b_rl", MATCH_AMOMIN_B | MASK_RL, MASK_AMOMIN_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomin_b_aq", MATCH_AMOMIN_B | MASK_AQ, MASK_AMOMIN_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomin_b_aqrl", MATCH_AMOMIN_B | MASK_AQRL, MASK_AMOMIN_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomax_b", MATCH_AMOMAX_B, MASK_AMOMAX_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomax_b_rl", MATCH_AMOMAX_B | MASK_RL, MASK_AMOMAX_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomax_b_aq", MATCH_AMOMAX_B | MASK_AQ, MASK_AMOMAX_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomax_b_aqrl", MATCH_AMOMAX_B | MASK_AQRL, MASK_AMOMAX_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amominu_b", MATCH_AMOMINU_B, MASK_AMOMINU_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amominu_b_rl", MATCH_AMOMINU_B | MASK_RL, MASK_AMOMINU_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amominu_b_aq", MATCH_AMOMINU_B | MASK_AQ, MASK_AMOMINU_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amominu_b_aqrl", MATCH_AMOMINU_B | MASK_AQRL, MASK_AMOMINU_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomaxu_b", MATCH_AMOMAXU_B, MASK_AMOMAXU_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomaxu_b_rl", MATCH_AMOMAXU_B | MASK_RL, MASK_AMOMAXU_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomaxu_b_aq", MATCH_AMOMAXU_B | MASK_AQ, MASK_AMOMAXU_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomaxu_b_aqrl", MATCH_AMOMAXU_B | MASK_AQRL, MASK_AMOMAXU_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amocas_b", MATCH_AMOCAS_B, MASK_AMOCAS_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amocas_b_rl", MATCH_AMOCAS_B | MASK_RL, MASK_AMOCAS_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amocas_b_aq", MATCH_AMOCAS_B | MASK_AQ, MASK_AMOCAS_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amocas_b_aqrl", MATCH_AMOCAS_B | MASK_AQRL, MASK_AMOCAS_B | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoadd_h", MATCH_AMOADD_H, MASK_AMOADD_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoadd_h_rl", MATCH_AMOADD_H | MASK_RL, MASK_AMOADD_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoadd_h_aq", MATCH_AMOADD_H | MASK_AQ, MASK_AMOADD_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoadd_h_aqrl", MATCH_AMOADD_H | MASK_AQRL, MASK_AMOADD_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoswap_h", MATCH_AMOSWAP_H, MASK_AMOSWAP_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoswap_h_rl", MATCH_AMOSWAP_H | MASK_RL, MASK_AMOSWAP_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoswap_h_aq", MATCH_AMOSWAP_H | MASK_AQ, MASK_AMOSWAP_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoswap_h_aqrl", MATCH_AMOSWAP_H | MASK_AQRL, MASK_AMOSWAP_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoand_h", MATCH_AMOAND_H, MASK_AMOAND_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoand_h_rl", MATCH_AMOAND_H | MASK_RL, MASK_AMOAND_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoand_h_aq", MATCH_AMOAND_H | MASK_AQ, MASK_AMOAND_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoand_h_aqrl", MATCH_AMOAND_H | MASK_AQRL, MASK_AMOAND_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoor_h", MATCH_AMOOR_H, MASK_AMOOR_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoor_h_rl", MATCH_AMOOR_H | MASK_RL, MASK_AMOOR_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoor_h_aq", MATCH_AMOOR_H | MASK_AQ, MASK_AMOOR_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoor_h_aqrl", MATCH_AMOOR_H | MASK_AQRL, MASK_AMOOR_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoxor_h", MATCH_AMOXOR_H, MASK_AMOXOR_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoxor_h_rl", MATCH_AMOXOR_H | MASK_RL, MASK_AMOXOR_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoxor_h_aq", MATCH_AMOXOR_H | MASK_AQ, MASK_AMOXOR_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amoxor_h_aqrl", MATCH_AMOXOR_H | MASK_AQRL, MASK_AMOXOR_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomin_h", MATCH_AMOMIN_H, MASK_AMOMIN_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomin_h_rl", MATCH_AMOMIN_H | MASK_RL, MASK_AMOMIN_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomin_h_aq", MATCH_AMOMIN_H | MASK_AQ, MASK_AMOMIN_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomin_h_aqrl", MATCH_AMOMIN_H | MASK_AQRL, MASK_AMOMIN_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomax_h", MATCH_AMOMAX_H, MASK_AMOMAX_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomax_h_rl", MATCH_AMOMAX_H | MASK_RL, MASK_AMOMAX_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomax_h_aq", MATCH_AMOMAX_H | MASK_AQ, MASK_AMOMAX_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomax_h_aqrl", MATCH_AMOMAX_H | MASK_AQRL, MASK_AMOMAX_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amominu_h", MATCH_AMOMINU_H, MASK_AMOMINU_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amominu_h_rl", MATCH_AMOMINU_H | MASK_RL, MASK_AMOMINU_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amominu_h_aq", MATCH_AMOMINU_H | MASK_AQ, MASK_AMOMINU_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amominu_h_aqrl", MATCH_AMOMINU_H | MASK_AQRL, MASK_AMOMINU_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomaxu_h", MATCH_AMOMAXU_H, MASK_AMOMAXU_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomaxu_h_rl", MATCH_AMOMAXU_H | MASK_RL, MASK_AMOMAXU_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomaxu_h_aq", MATCH_AMOMAXU_H | MASK_AQ, MASK_AMOMAXU_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amomaxu_h_aqrl", MATCH_AMOMAXU_H | MASK_AQRL, MASK_AMOMAXU_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amocas_h", MATCH_AMOCAS_H, MASK_AMOCAS_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amocas_h_rl", MATCH_AMOCAS_H | MASK_RL, MASK_AMOCAS_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amocas_h_aq", MATCH_AMOCAS_H | MASK_AQ, MASK_AMOCAS_H | MASK_AQRL, "dt(", EXT_ZABHA},
  {"amocas_h_aqrl", MATCH_AMOCAS_H | MASK_AQRL, MASK_AMOCAS_H | MASK_AQRL, "dt(", EXT_ZABHA},
  // ZICFISS AMO
  {"ssamoswap_w", MATCH_SSAMOSWAP_W, MASK_SSAMOSWAP_W | MASK_AQRL, "dt(", EXT_ZICFISS},
  {"ssamoswap_w_rl", MATCH_SSAMOSWAP_W | MASK_RL, MASK_SSAMOSWAP_W | MASK_AQRL, "dt(", EXT_ZICFISS},
  {"ssamoswap_w_aq", MATCH_SSAMOSWAP_W | MASK_AQ, MASK_SSAMOSWAP_W | MASK_AQRL, "dt(", EXT_ZICFISS},
  {"ssamoswap_w_aqrl", MATCH_SSAMOSWAP_W | MASK_AQRL, MASK_SSAMOSWAP_W | MASK_AQRL, "dt(", EXT_ZICFISS},
  {"ssamoswap_d", MATCH_SSAMOSWAP_D, MASK_SSAMOSWAP_D | MASK_AQRL, "dt(", EXT_ZICFISS, RV64},
  {"ssamoswap_d_rl", MATCH_SSAMOSWAP_D | MASK_RL, MASK_SSAMOSWAP_D | MASK_AQRL, "dt(", EXT_ZICFISS, RV64},
  {"ssamoswap_d_aq", MATCH_SSAMOSWAP_D | MASK_AQ, MASK_SSAMOSWAP_D | MASK_AQRL, "dt(", EXT_ZICFISS, RV64},
  {"ssamoswap_d_aqrl", MATCH_SSAMOSWAP_D | MASK_AQRL, MASK_SSAMOSWAP_D | MASK_AQRL, "dt(", EXT_ZICFISS, RV64},
  // ZIMOP: all mop.r/mop.rr variants as explicit rows.
  // Zicfiss sspush/sspopchk have higher priority (earlier in table)
  // and will correctly shadow the mop.r.28/mop.rr.7 overlapping encodings.
  INSN(mop_r_0, "ds", EXT_ZIMOP),
  INSN(mop_r_1, "ds", EXT_ZIMOP),
  INSN(mop_r_2, "ds", EXT_ZIMOP),
  INSN(mop_r_3, "ds", EXT_ZIMOP),
  INSN(mop_r_4, "ds", EXT_ZIMOP),
  INSN(mop_r_5, "ds", EXT_ZIMOP),
  INSN(mop_r_6, "ds", EXT_ZIMOP),
  INSN(mop_r_7, "ds", EXT_ZIMOP),
  INSN(mop_r_8, "ds", EXT_ZIMOP),
  INSN(mop_r_9, "ds", EXT_ZIMOP),
  INSN(mop_r_10, "ds", EXT_ZIMOP),
  INSN(mop_r_11, "ds", EXT_ZIMOP),
  INSN(mop_r_12, "ds", EXT_ZIMOP),
  INSN(mop_r_13, "ds", EXT_ZIMOP),
  INSN(mop_r_14, "ds", EXT_ZIMOP),
  INSN(mop_r_15, "ds", EXT_ZIMOP),
  INSN(mop_r_16, "ds", EXT_ZIMOP),
  INSN(mop_r_17, "ds", EXT_ZIMOP),
  INSN(mop_r_18, "ds", EXT_ZIMOP),
  INSN(mop_r_19, "ds", EXT_ZIMOP),
  INSN(mop_r_20, "ds", EXT_ZIMOP),
  INSN(mop_r_21, "ds", EXT_ZIMOP),
  INSN(mop_r_22, "ds", EXT_ZIMOP),
  INSN(mop_r_23, "ds", EXT_ZIMOP),
  INSN(mop_r_24, "ds", EXT_ZIMOP),
  INSN(mop_r_25, "ds", EXT_ZIMOP),
  INSN(mop_r_26, "ds", EXT_ZIMOP),
  INSN(mop_r_27, "ds", EXT_ZIMOP),
  INSN(mop_r_28, "ds", EXT_ZIMOP),
  INSN(mop_r_29, "ds", EXT_ZIMOP),
  INSN(mop_r_30, "ds", EXT_ZIMOP),
  INSN(mop_r_31, "ds", EXT_ZIMOP),
  INSN(mop_rr_0, "dst", EXT_ZIMOP),
  INSN(mop_rr_1, "dst", EXT_ZIMOP),
  INSN(mop_rr_2, "dst", EXT_ZIMOP),
  INSN(mop_rr_3, "dst", EXT_ZIMOP),
  INSN(mop_rr_4, "dst", EXT_ZIMOP),
  INSN(mop_rr_5, "dst", EXT_ZIMOP),
  INSN(mop_rr_6, "dst", EXT_ZIMOP),
  INSN(mop_rr_7, "dst", EXT_ZIMOP),

  // VECTOR instructions (has_any_vector)
  INSN(vsetivli, "dzW", ANY_V),
  INSN(vsetvli, "dsW", ANY_V),
  INSN(vsetvl, "dst", ANY_V),
  INSN(vlm_v, "A(?k", ANY_V),
  INSN(vsm_v, "G(?k", ANY_V),
  {"vs1r.v", MATCH_VS1R_V, MASK_VS1R_V | (0x7ul<<29), "G(", ANY_V},
  {"vs2r.v", MATCH_VS2R_V, MASK_VS2R_V | (0x7ul<<29), "G(", ANY_V},
  {"vs4r.v", MATCH_VS4R_V, MASK_VS4R_V | (0x7ul<<29), "G(", ANY_V},
  {"vs8r.v", MATCH_VS8R_V, MASK_VS8R_V | (0x7ul<<29), "G(", ANY_V},
  INSN(vadd_vv, "ACB?k", ANY_V),
  INSN(vadd_vx, "ACs?k", ANY_V),
  INSN(vadd_vi, "AC5?k", ANY_V),
  INSN(vsub_vv, "ACB?k", ANY_V),
  INSN(vsub_vx, "ACs?k", ANY_V),
  INSN(vrsub_vx, "ACs?k", ANY_V),
  INSN(vrsub_vi, "AC5?k", ANY_V),
  INSN(vminu_vv, "ACB?k", ANY_V),
  INSN(vminu_vx, "ACs?k", ANY_V),
  INSN(vmin_vv, "ACB?k", ANY_V),
  INSN(vmin_vx, "ACs?k", ANY_V),
  INSN(vmaxu_vv, "ACB?k", ANY_V),
  INSN(vmaxu_vx, "ACs?k", ANY_V),
  INSN(vmax_vv, "ACB?k", ANY_V),
  INSN(vmax_vx, "ACs?k", ANY_V),
  INSN(vand_vv, "ACB?k", ANY_V),
  INSN(vand_vx, "ACs?k", ANY_V),
  INSN(vand_vi, "AC5?k", ANY_V),
  INSN(vor_vv, "ACB?k", ANY_V),
  INSN(vor_vx, "ACs?k", ANY_V),
  INSN(vor_vi, "AC5?k", ANY_V),
  INSN(vxor_vv, "ACB?k", ANY_V),
  INSN(vxor_vx, "ACs?k", ANY_V),
  INSN(vxor_vi, "AC5?k", ANY_V),
  INSN(vrgather_vv, "ACB?k", ANY_V),
  INSN(vrgather_vx, "ACs?k", ANY_V),
  INSN(vrgather_vi, "ACz?k", ANY_V),
  INSN(vrgatherei16_vv, "ACB?k", ANY_V),
  INSN(vslideup_vx, "ACs?k", ANY_V),
  INSN(vslideup_vi, "ACz?k", ANY_V),
  INSN(vslidedown_vx, "ACs?k", ANY_V),
  INSN(vslidedown_vi, "ACz?k", ANY_V),
  {"vadc_vvm", MATCH_VADC_VVM, MASK_VADC_VVM|(1<<25), "ACBK", ANY_V},
  {"vadc_vxm", MATCH_VADC_VXM, MASK_VADC_VXM|(1<<25), "ACsK", ANY_V},
  {"vadc_vim", MATCH_VADC_VIM, MASK_VADC_VIM|(1<<25), "AC5K", ANY_V},
  {"vsbc_vvm", MATCH_VSBC_VVM, MASK_VSBC_VVM|(1<<25), "ACBK", ANY_V},
  {"vsbc_vxm", MATCH_VSBC_VXM, MASK_VSBC_VXM|(1<<25), "ACsK", ANY_V},
  {"vmadc_vvm", MATCH_VMADC_VVM, MASK_VMADC_VVM|(1<<25), "ACBK", ANY_V},
  {"vmadc_vxm", MATCH_VMADC_VXM, MASK_VMADC_VXM|(1<<25), "ACsK", ANY_V},
  {"vmadc_vim", MATCH_VMADC_VIM, MASK_VMADC_VIM|(1<<25), "AC5K", ANY_V},
  INSN(vmadc_vv, "ACB?k", ANY_V),
  INSN(vmadc_vx, "ACs?k", ANY_V),
  INSN(vmadc_vi, "AC5?k", ANY_V),
  {"vmsbc_vvm", MATCH_VMSBC_VVM, MASK_VMSBC_VVM|(1<<25), "ACBK", ANY_V},
  {"vmsbc_vxm", MATCH_VMSBC_VXM, MASK_VMSBC_VXM|(1<<25), "ACsK", ANY_V},
  INSN(vmsbc_vv, "ACB?k", ANY_V),
  INSN(vmsbc_vx, "ACs?k", ANY_V),
  {"vmerge_vvm", MATCH_VMERGE_VVM, MASK_VMERGE_VVM|(1<<25), "ACBK", ANY_V},
  {"vmerge_vxm", MATCH_VMERGE_VXM, MASK_VMERGE_VXM|(1<<25), "ACsK", ANY_V},
  {"vmerge_vim", MATCH_VMERGE_VIM, MASK_VMERGE_VIM|(1<<25), "AC5K", ANY_V},
  INSN(vmv_v_i, "A5", ANY_V),
  INSN(vmv_v_v, "AB", ANY_V),
  INSN(vmv_v_x, "As", ANY_V),
  INSN(vmseq_vv, "ACB?k", ANY_V),
  INSN(vmseq_vx, "ACs?k", ANY_V),
  INSN(vmseq_vi, "AC5?k", ANY_V),
  INSN(vmsne_vv, "ACB?k", ANY_V),
  INSN(vmsne_vx, "ACs?k", ANY_V),
  INSN(vmsne_vi, "AC5?k", ANY_V),
  INSN(vmsltu_vv, "ACB?k", ANY_V),
  INSN(vmsltu_vx, "ACs?k", ANY_V),
  INSN(vmslt_vv, "ACB?k", ANY_V),
  INSN(vmslt_vx, "ACs?k", ANY_V),
  INSN(vmsleu_vv, "ACB?k", ANY_V),
  INSN(vmsleu_vx, "ACs?k", ANY_V),
  INSN(vmsleu_vi, "AC5?k", ANY_V),
  INSN(vmsle_vv, "ACB?k", ANY_V),
  INSN(vmsle_vx, "ACs?k", ANY_V),
  INSN(vmsle_vi, "AC5?k", ANY_V),
  INSN(vmsgtu_vx, "ACs?k", ANY_V),
  INSN(vmsgtu_vi, "AC5?k", ANY_V),
  INSN(vmsgt_vx, "ACs?k", ANY_V),
  INSN(vmsgt_vi, "AC5?k", ANY_V),
  INSN(vsaddu_vv, "ACB?k", ANY_V),
  INSN(vsaddu_vx, "ACs?k", ANY_V),
  INSN(vsaddu_vi, "AC5?k", ANY_V),
  INSN(vsadd_vv, "ACB?k", ANY_V),
  INSN(vsadd_vx, "ACs?k", ANY_V),
  INSN(vsadd_vi, "AC5?k", ANY_V),
  INSN(vssubu_vv, "ACB?k", ANY_V),
  INSN(vssubu_vx, "ACs?k", ANY_V),
  INSN(vssub_vv, "ACB?k", ANY_V),
  INSN(vssub_vx, "ACs?k", ANY_V),
  INSN(vsll_vv, "ACB?k", ANY_V),
  INSN(vsll_vx, "ACs?k", ANY_V),
  INSN(vsll_vi, "ACz?k", ANY_V),
  INSN(vmv1r_v, "AC", ANY_V),
  INSN(vmv2r_v, "AC", ANY_V),
  INSN(vmv4r_v, "AC", ANY_V),
  INSN(vmv8r_v, "AC", ANY_V),
  INSN(vsmul_vv, "ACB?k", ANY_V),
  INSN(vsmul_vx, "ACs?k", ANY_V),
  INSN(vsrl_vv, "ACB?k", ANY_V),
  INSN(vsrl_vx, "ACs?k", ANY_V),
  INSN(vsrl_vi, "ACz?k", ANY_V),
  INSN(vsra_vv, "ACB?k", ANY_V),
  INSN(vsra_vx, "ACs?k", ANY_V),
  INSN(vsra_vi, "ACz?k", ANY_V),
  INSN(vssrl_vv, "ACB?k", ANY_V),
  INSN(vssrl_vx, "ACs?k", ANY_V),
  INSN(vssrl_vi, "ACz?k", ANY_V),
  INSN(vssra_vv, "ACB?k", ANY_V),
  INSN(vssra_vx, "ACs?k", ANY_V),
  INSN(vssra_vi, "ACz?k", ANY_V),
  INSN(vnsrl_wv, "ACB?k", ANY_V),
  INSN(vnsrl_wx, "ACs?k", ANY_V),
  INSN(vnsrl_wi, "ACz?k", ANY_V),
  INSN(vnsra_wv, "ACB?k", ANY_V),
  INSN(vnsra_wx, "ACs?k", ANY_V),
  INSN(vnsra_wi, "ACz?k", ANY_V),
  INSN(vnclipu_wv, "ACB?k", ANY_V),
  INSN(vnclipu_wx, "ACs?k", ANY_V),
  INSN(vnclipu_wi, "ACz?k", ANY_V),
  INSN(vnclip_wv, "ACB?k", ANY_V),
  INSN(vnclip_wx, "ACs?k", ANY_V),
  INSN(vnclip_wi, "ACz?k", ANY_V),
  INSN(vwredsumu_vs, "ACB?k", ANY_V),
  INSN(vwredsum_vs, "ACB?k", ANY_V),
  INSN(vaaddu_vv, "ACB?k", ANY_V),
  INSN(vaaddu_vx, "ACs?k", ANY_V),
  INSN(vaadd_vv, "ACB?k", ANY_V),
  INSN(vaadd_vx, "ACs?k", ANY_V),
  INSN(vasubu_vv, "ACB?k", ANY_V),
  INSN(vasubu_vx, "ACs?k", ANY_V),
  INSN(vasub_vv, "ACB?k", ANY_V),
  INSN(vasub_vx, "ACs?k", ANY_V),
  INSN(vredsum_vs, "ACB?k", ANY_V),
  INSN(vredand_vs, "ACB?k", ANY_V),
  INSN(vredor_vs, "ACB?k", ANY_V),
  INSN(vredxor_vs, "ACB?k", ANY_V),
  INSN(vredminu_vs, "ACB?k", ANY_V),
  INSN(vredmin_vs, "ACB?k", ANY_V),
  INSN(vredmaxu_vs, "ACB?k", ANY_V),
  INSN(vredmax_vs, "ACB?k", ANY_V),
  INSN(vslide1up_vx, "ACs?k", ANY_V),
  INSN(vslide1down_vx, "ACs?k", ANY_V),
  INSN(vmv_x_s, "dC", ANY_V),
  INSN(vcpop_m, "dC?k", ANY_V),
  INSN(vfirst_m, "dC?k", ANY_V),
  INSN(vmv_s_x, "As", ANY_V),
  INSN(vzext_vf2, "AC?k", ANY_V),
  INSN(vsext_vf2, "AC?k", ANY_V),
  INSN(vzext_vf4, "AC?k", ANY_V),
  INSN(vsext_vf4, "AC?k", ANY_V),
  INSN(vzext_vf8, "AC?k", ANY_V),
  INSN(vsext_vf8, "AC?k", ANY_V),
  INSN(vmsbf_m, "AC?k", ANY_V),
  INSN(vmsof_m, "AC?k", ANY_V),
  INSN(vmsif_m, "AC?k", ANY_V),
  INSN(viota_m, "AC?k", ANY_V),
  INSN(vid_v, "A?k", ANY_V),
  INSN(vcompress_vm, "ACB", ANY_V),
  INSN(vmandn_mm, "ACB?k", ANY_V),
  INSN(vmand_mm, "ACB?k", ANY_V),
  INSN(vmor_mm, "ACB?k", ANY_V),
  INSN(vmxor_mm, "ACB?k", ANY_V),
  INSN(vmorn_mm, "ACB?k", ANY_V),
  INSN(vmnand_mm, "ACB?k", ANY_V),
  INSN(vmnor_mm, "ACB?k", ANY_V),
  INSN(vmxnor_mm, "ACB?k", ANY_V),
  INSN(vdivu_vv, "ACB?k", ANY_V),
  INSN(vdivu_vx, "ACs?k", ANY_V),
  INSN(vdiv_vv, "ACB?k", ANY_V),
  INSN(vdiv_vx, "ACs?k", ANY_V),
  INSN(vremu_vv, "ACB?k", ANY_V),
  INSN(vremu_vx, "ACs?k", ANY_V),
  INSN(vrem_vv, "ACB?k", ANY_V),
  INSN(vrem_vx, "ACs?k", ANY_V),
  INSN(vmulhu_vv, "ACB?k", ANY_V),
  INSN(vmulhu_vx, "ACs?k", ANY_V),
  INSN(vmul_vv, "ACB?k", ANY_V),
  INSN(vmul_vx, "ACs?k", ANY_V),
  INSN(vmulhsu_vv, "ACB?k", ANY_V),
  INSN(vmulhsu_vx, "ACs?k", ANY_V),
  INSN(vmulh_vv, "ACB?k", ANY_V),
  INSN(vmulh_vx, "ACs?k", ANY_V),
  INSN(vmadd_vv, "ABC?k", ANY_V),
  INSN(vmadd_vx, "AsC?k", ANY_V),
  INSN(vnmsub_vv, "ABC?k", ANY_V),
  INSN(vnmsub_vx, "AsC?k", ANY_V),
  INSN(vmacc_vv, "ABC?k", ANY_V),
  INSN(vmacc_vx, "AsC?k", ANY_V),
  INSN(vnmsac_vv, "ABC?k", ANY_V),
  INSN(vnmsac_vx, "AsC?k", ANY_V),
  INSN(vwaddu_vv, "ACB?k", ANY_V),
  INSN(vwaddu_vx, "ACs?k", ANY_V),
  INSN(vwadd_vv, "ACB?k", ANY_V),
  INSN(vwadd_vx, "ACs?k", ANY_V),
  INSN(vwsubu_vv, "ACB?k", ANY_V),
  INSN(vwsubu_vx, "ACs?k", ANY_V),
  INSN(vwsub_vv, "ACB?k", ANY_V),
  INSN(vwsub_vx, "ACs?k", ANY_V),
  INSN(vwaddu_wv, "ACB?k", ANY_V),
  INSN(vwaddu_wx, "ACs?k", ANY_V),
  INSN(vwadd_wv, "ACB?k", ANY_V),
  INSN(vwadd_wx, "ACs?k", ANY_V),
  INSN(vwsubu_wv, "ACB?k", ANY_V),
  INSN(vwsubu_wx, "ACs?k", ANY_V),
  INSN(vwsub_wv, "ACB?k", ANY_V),
  INSN(vwsub_wx, "ACs?k", ANY_V),
  INSN(vwmulu_vv, "ACB?k", ANY_V),
  INSN(vwmulu_vx, "ACs?k", ANY_V),
  INSN(vwmulsu_vv, "ACB?k", ANY_V),
  INSN(vwmulsu_vx, "ACs?k", ANY_V),
  INSN(vwmul_vv, "ACB?k", ANY_V),
  INSN(vwmul_vx, "ACs?k", ANY_V),
  INSN(vwmaccu_vv, "ABC?k", ANY_V),
  INSN(vwmaccu_vx, "AsC?k", ANY_V),
  INSN(vwmacc_vv, "ABC?k", ANY_V),
  INSN(vwmacc_vx, "AsC?k", ANY_V),
  INSN(vwmaccus_vx, "AsC?k", ANY_V),
  INSN(vwmaccsu_vv, "ABC?k", ANY_V),
  INSN(vwmaccsu_vx, "AsC?k", ANY_V),
  INSN(vdot4a_vv, "ACB?k", ANY_V, ANY_XLEN, EXT_ZVDOT4A),
  INSN(vdot4a_vx, "ACs?k", ANY_V, ANY_XLEN, EXT_ZVDOT4A),
  INSN(vdot4au_vv, "ACB?k", ANY_V, ANY_XLEN, EXT_ZVDOT4A),
  INSN(vdot4au_vx, "ACs?k", ANY_V, ANY_XLEN, EXT_ZVDOT4A),
  INSN(vdot4asu_vv, "ACB?k", ANY_V, ANY_XLEN, EXT_ZVDOT4A),
  INSN(vdot4asu_vx, "ACs?k", ANY_V, ANY_XLEN, EXT_ZVDOT4A),
  INSN(vdot4aus_vx, "ACs?k", ANY_V, ANY_XLEN, EXT_ZVDOT4A),
  INSN(vqwbdotau_vv, "A[B]?k", ANY_V, ANY_XLEN, ZVQWBDOTA8I_OR_16I),
  INSN(vqwbdotas_vv, "A[B]?k", ANY_V, ANY_XLEN, ZVQWBDOTA8I_OR_16I),
  INSN(vfqwbdota_vv, "A[B]?k", ANY_V, ANY_XLEN, EXT_ZVFQWBDOTA8F),
  INSN(vfqwbdota_alt_vv, "A[B]?k", ANY_V, ANY_XLEN, EXT_ZVFQWBDOTA8F),
  INSN(vfwbdota_vv, "A[B]?k", ANY_V, ANY_XLEN, EXT_ZVFWBDOTA16BF),
  INSN(vfbdota_vv, "A[B]?k", ANY_V, ANY_XLEN, EXT_ZVFBDOTA32F),
  INSN(vqwdotau_vv, "ACB?k", ANY_V, ANY_XLEN, ZVQWDOTA8I_OR_16I),
  INSN(vqwdotas_vv, "ACB?k", ANY_V, ANY_XLEN, ZVQWDOTA8I_OR_16I),
  INSN(vfqwdota_vv, "ACB?k", ANY_V, ANY_XLEN, EXT_ZVFQWDOTA8F),
  INSN(vfqwdota_alt_vv, "ACB?k", ANY_V, ANY_XLEN, EXT_ZVFQWDOTA8F),
  INSN(vfwdota_vv, "ACB?k", ANY_V, ANY_XLEN, EXT_ZVFWDOTA16BF),
  INSN(vfadd_vv, "ACB?k", ANY_V),
  INSN(vfadd_vf, "ACS?k", ANY_V),
  INSN(vfredusum_vs, "ACB?k", ANY_V),
  INSN(vfsub_vv, "ACB?k", ANY_V),
  INSN(vfsub_vf, "ACS?k", ANY_V),
  INSN(vfredosum_vs, "ACB?k", ANY_V),
  INSN(vfmin_vv, "ACB?k", ANY_V),
  INSN(vfmin_vf, "ACS?k", ANY_V),
  INSN(vfredmin_vs, "ACB?k", ANY_V),
  INSN(vfmax_vv, "ACB?k", ANY_V),
  INSN(vfmax_vf, "ACS?k", ANY_V),
  INSN(vfredmax_vs, "ACB?k", ANY_V),
  INSN(vfsgnj_vv, "ACB?k", ANY_V),
  INSN(vfsgnj_vf, "ACS?k", ANY_V),
  INSN(vfsgnjn_vv, "ACB?k", ANY_V),
  INSN(vfsgnjn_vf, "ACS?k", ANY_V),
  INSN(vfsgnjx_vv, "ACB?k", ANY_V),
  INSN(vfsgnjx_vf, "ACS?k", ANY_V),
  INSN(vfmv_f_s, "DC", ANY_V),
  INSN(vfmv_s_f, "AS", ANY_V),
  INSN(vfslide1up_vf, "ACS?k", ANY_V),
  INSN(vfslide1down_vf, "ACS?k", ANY_V),
  INSN(vfmerge_vfm, "ACSK", ANY_V),
  INSN(vfmv_v_f, "AS", ANY_V),
  INSN(vmfeq_vv, "ACB?k", ANY_V),
  INSN(vmfeq_vf, "ACS?k", ANY_V),
  INSN(vmfle_vv, "ACB?k", ANY_V),
  INSN(vmfle_vf, "ACS?k", ANY_V),
  INSN(vmflt_vv, "ACB?k", ANY_V),
  INSN(vmflt_vf, "ACS?k", ANY_V),
  INSN(vmfne_vv, "ACB?k", ANY_V),
  INSN(vmfne_vf, "ACS?k", ANY_V),
  INSN(vmfgt_vf, "ACS?k", ANY_V),
  INSN(vmfge_vf, "ACS?k", ANY_V),
  INSN(vfdiv_vv, "ACB?k", ANY_V),
  INSN(vfdiv_vf, "ACS?k", ANY_V),
  INSN(vfrdiv_vf, "ACS?k", ANY_V),
  INSN(vfcvt_rtz_xu_f_v, "AC?k", ANY_V),
  INSN(vfcvt_rtz_x_f_v, "AC?k", ANY_V),
  INSN(vfcvt_xu_f_v, "AC?k", ANY_V),
  INSN(vfcvt_x_f_v, "AC?k", ANY_V),
  INSN(vfcvt_f_xu_v, "AC?k", ANY_V),
  INSN(vfcvt_f_x_v, "AC?k", ANY_V),
  INSN(vfwcvt_rtz_xu_f_v, "AC?k", ANY_V),
  INSN(vfwcvt_rtz_x_f_v, "AC?k", ANY_V),
  INSN(vfwcvt_xu_f_v, "AC?k", ANY_V),
  INSN(vfwcvt_x_f_v, "AC?k", ANY_V),
  INSN(vfwcvt_f_xu_v, "AC?k", ANY_V),
  INSN(vfwcvt_f_x_v, "AC?k", ANY_V),
  INSN(vfwcvt_f_f_v, "AC?k", ANY_V),
  INSN(vfncvt_rtz_xu_f_w, "AC?k", ANY_V),
  INSN(vfncvt_rtz_x_f_w, "AC?k", ANY_V),
  INSN(vfncvt_xu_f_w, "AC?k", ANY_V),
  INSN(vfncvt_x_f_w, "AC?k", ANY_V),
  INSN(vfncvt_f_xu_w, "AC?k", ANY_V),
  INSN(vfncvt_f_x_w, "AC?k", ANY_V),
  INSN(vfncvt_f_f_w, "AC?k", ANY_V),
  INSN(vfncvt_rod_f_f_w, "AC?k", ANY_V),
  INSN(vfsqrt_v, "AC?k", ANY_V),
  INSN(vfrsqrt7_v, "AC?k", ANY_V),
  INSN(vfrec7_v, "AC?k", ANY_V),
  INSN(vfclass_v, "AC?k", ANY_V),
  INSN(vfmul_vv, "ACB?k", ANY_V),
  INSN(vfmul_vf, "ACS?k", ANY_V),
  INSN(vfrsub_vf, "ACS?k", ANY_V),
  INSN(vfmadd_vv, "ABC?k", ANY_V),
  INSN(vfmadd_vf, "ASC?k", ANY_V),
  INSN(vfnmadd_vv, "ABC?k", ANY_V),
  INSN(vfnmadd_vf, "ASC?k", ANY_V),
  INSN(vfmsub_vv, "ABC?k", ANY_V),
  INSN(vfmsub_vf, "ASC?k", ANY_V),
  INSN(vfnmsub_vv, "ABC?k", ANY_V),
  INSN(vfnmsub_vf, "ASC?k", ANY_V),
  INSN(vfmacc_vv, "ABC?k", ANY_V),
  INSN(vfmacc_vf, "ASC?k", ANY_V),
  INSN(vfnmacc_vv, "ABC?k", ANY_V),
  INSN(vfnmacc_vf, "ASC?k", ANY_V),
  INSN(vfmsac_vv, "ABC?k", ANY_V),
  INSN(vfmsac_vf, "ASC?k", ANY_V),
  INSN(vfnmsac_vv, "ABC?k", ANY_V),
  INSN(vfnmsac_vf, "ASC?k", ANY_V),
  INSN(vfwadd_vv, "ACB?k", ANY_V),
  INSN(vfwadd_vf, "ACS?k", ANY_V),
  INSN(vfwredusum_vs, "ACB?k", ANY_V),
  INSN(vfwsub_vv, "ACB?k", ANY_V),
  INSN(vfwsub_vf, "ACS?k", ANY_V),
  INSN(vfwredosum_vs, "ACB?k", ANY_V),
  INSN(vfwadd_wv, "ACB?k", ANY_V),
  INSN(vfwadd_wf, "ACS?k", ANY_V),
  INSN(vfwsub_wv, "ACB?k", ANY_V),
  INSN(vfwsub_wf, "ACS?k", ANY_V),
  INSN(vfwmul_vv, "ACB?k", ANY_V),
  INSN(vfwmul_vf, "ACS?k", ANY_V),
  INSN(vfwmacc_vv, "ABC?k", ANY_V),
  INSN(vfwmacc_vf, "ASC?k", ANY_V),
  INSN(vfwnmacc_vv, "ABC?k", ANY_V),
  INSN(vfwnmacc_vf, "ASC?k", ANY_V),
  INSN(vfwmsac_vv, "ABC?k", ANY_V),
  INSN(vfwmsac_vf, "ASC?k", ANY_V),
  INSN(vfwnmsac_vv, "ABC?k", ANY_V),
  INSN(vfwnmsac_vf, "ASC?k", ANY_V),
  INSN(vfext_vf2, "AC?k", EXT_ZVFOFP4MIN),
  INSN(vfncvt_f_f_q, "AC?k", EXT_ZVFOFP8MIN),
  INSN(vfncvt_sat_f_f_q, "AC?k", EXT_ZVFOFP8MIN),
  INSN(vfncvtbf16_sat_f_f_w, "AC?k", EXT_ZVFOFP8MIN),
  INSN(vfncvtbf16_f_f_w, "AC?k", EXT_ZVFBFMIN),
  INSN(vfwcvtbf16_f_f_v, "AC?k", EXT_ZVFBFMIN),
  INSN(vfwmaccbf16_vv, "ABC?k", EXT_ZVFBFWMA),
  INSN(vfwmaccbf16_vf, "ASC?k", EXT_ZVFBFWMA),
  INSN(vabd_vv, "ACB?k", EXT_ZVABD),
  INSN(vabd_vx, "ACs?k", EXT_ZVABD),
  INSN(vabdu_vv, "ACB?k", EXT_ZVABD),
  INSN(vabdu_vx, "ACs?k", EXT_ZVABD),
  INSN(vwabda_vv, "ACB?k", EXT_ZVABD),
  INSN(vwabda_vx, "ACs?k", EXT_ZVABD),
  INSN(vwabdau_vv, "ACB?k", EXT_ZVABD),
  INSN(vwabdau_vx, "ACs?k", EXT_ZVABD),
  INSN(vzip_vv, "ACB?k", EXT_ZVZIP),
  INSN(vunzipe_v, "AC?k", EXT_ZVZIP),
  INSN(vunzipo_v, "AC?k", EXT_ZVZIP),
  INSN(vpaire_vv, "ACB?k", EXT_ZVZIP),
  INSN(vpairo_vv, "ACB?k", EXT_ZVZIP),
  INSN(vandn_vv, "ACB?k", EXT_ZVKB),
  INSN(vandn_vx, "ACs?k", EXT_ZVKB),
  INSN(vbrev8_v, "AC?k", EXT_ZVKB),
  INSN(vrev8_v, "AC?k", EXT_ZVKB),
  INSN(vrol_vv, "ACB?k", EXT_ZVKB),
  INSN(vrol_vx, "ACs?k", EXT_ZVKB),
  INSN(vror_vv, "ACB?k", EXT_ZVKB),
  INSN(vror_vx, "ACs?k", EXT_ZVKB),
  INSN(vror_vi, "AC6?k", EXT_ZVKB),
  INSN(vbrev_v, "AC?k", EXT_ZVBB),
  INSN(vclz_v, "AC?k", EXT_ZVBB),
  INSN(vctz_v, "AC?k", EXT_ZVBB),
  INSN(vcpop_v, "AC?k", EXT_ZVBB),
  INSN(vwsll_vv, "ACB?k", EXT_ZVBB),
  INSN(vwsll_vx, "ACs?k", EXT_ZVBB),
  INSN(vwsll_vi, "ACz?k", EXT_ZVBB),
  INSN(vclmul_vv, "ACB?k", EXT_ZVBC),
  INSN(vclmul_vx, "ACs?k", EXT_ZVBC),
  INSN(vclmulh_vv, "ACB?k", EXT_ZVBC),
  INSN(vclmulh_vx, "ACs?k", EXT_ZVBC),
  INSN(vgmul_vv, "AC?k", EXT_ZVKG),
  INSN(vghsh_vv, "ACB?k", EXT_ZVKG),
  INSN(vaesdm_vv, "AC?k", EXT_ZVKNED),
  INSN(vaesdm_vs, "AC?k", EXT_ZVKNED),
  INSN(vaesdf_vv, "AC?k", EXT_ZVKNED),
  INSN(vaesdf_vs, "AC?k", EXT_ZVKNED),
  INSN(vaesem_vv, "AC?k", EXT_ZVKNED),
  INSN(vaesem_vs, "AC?k", EXT_ZVKNED),
  INSN(vaesef_vv, "AC?k", EXT_ZVKNED),
  INSN(vaesef_vs, "AC?k", EXT_ZVKNED),
  INSN(vaesz_vs, "AC?k", EXT_ZVKNED),
  INSN(vaeskf1_vi, "ACz?k", EXT_ZVKNED),
  INSN(vaeskf2_vi, "ACz?k", EXT_ZVKNED),
  INSN(vsha2ms_vv, "ACB?k", ZVKNHA_OR_ZVKNHB),
  INSN(vsha2ch_vv, "ACB?k", ZVKNHA_OR_ZVKNHB),
  INSN(vsha2cl_vv, "ACB?k", ZVKNHA_OR_ZVKNHB),
  INSN(vsm4k_vi, "ACz?k", EXT_ZVKSED),
  INSN(vsm4r_vv, "AC?k", EXT_ZVKSED),
  INSN(vsm4r_vs, "AC?k", EXT_ZVKSED),
  INSN(vsm3c_vi, "ACz?k", EXT_ZVKSH),
  INSN(vsm3me_vv, "ACB?k", EXT_ZVKSH),
  // vl1re8..vl8re64 whole-register loads
  {"vl1re8.v", MATCH_VL1RE8_V, MASK_VL1RE8_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl1re16.v", MATCH_VL1RE16_V, MASK_VL1RE16_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl1re32.v", MATCH_VL1RE32_V, MASK_VL1RE32_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl1re64.v", MATCH_VL1RE64_V, MASK_VL1RE64_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl2re8.v", MATCH_VL2RE8_V, MASK_VL2RE8_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl2re16.v", MATCH_VL2RE16_V, MASK_VL2RE16_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl2re32.v", MATCH_VL2RE32_V, MASK_VL2RE32_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl2re64.v", MATCH_VL2RE64_V, MASK_VL2RE64_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl4re8.v", MATCH_VL4RE8_V, MASK_VL4RE8_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl4re16.v", MATCH_VL4RE16_V, MASK_VL4RE16_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl4re32.v", MATCH_VL4RE32_V, MASK_VL4RE32_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl4re64.v", MATCH_VL4RE64_V, MASK_VL4RE64_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl8re8.v", MATCH_VL8RE8_V, MASK_VL8RE8_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl8re16.v", MATCH_VL8RE16_V, MASK_VL8RE16_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl8re32.v", MATCH_VL8RE32_V, MASK_VL8RE32_V | (0x7ul<<29), "A(?k", ANY_V},
  {"vl8re64.v", MATCH_VL8RE64_V, MASK_VL8RE64_V | (0x7ul<<29), "A(?k", ANY_V},
  // mew=1 whole-register loads (EEW 128..1024)
  {"vl1re128.v", MATCH_VL1RE8_V | SEG(1) | EW128, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl1re256.v", MATCH_VL1RE8_V | SEG(1) | EW256, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl1re512.v", MATCH_VL1RE8_V | SEG(1) | EW512, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl1re1024.v", MATCH_VL1RE8_V | SEG(1) | EW1024, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl2re128.v", MATCH_VL1RE8_V | SEG(2) | EW128, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl2re256.v", MATCH_VL1RE8_V | SEG(2) | EW256, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl2re512.v", MATCH_VL1RE8_V | SEG(2) | EW512, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl2re1024.v", MATCH_VL1RE8_V | SEG(2) | EW1024, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl4re128.v", MATCH_VL1RE8_V | SEG(4) | EW128, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl4re256.v", MATCH_VL1RE8_V | SEG(4) | EW256, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl4re512.v", MATCH_VL1RE8_V | SEG(4) | EW512, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl4re1024.v", MATCH_VL1RE8_V | SEG(4) | EW1024, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl8re128.v", MATCH_VL1RE8_V | SEG(8) | EW128, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl8re256.v", MATCH_VL1RE8_V | SEG(8) | EW256, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl8re512.v", MATCH_VL1RE8_V | SEG(8) | EW512, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},
  {"vl8re1024.v", MATCH_VL1RE8_V | SEG(8) | EW1024, MASK_VL1RE8_V | MASK_NF, "A(?k", ANY_V},

  // VECTOR segment load/store (9 types × 8 element widths × 8 nf values)
  {"vle8.v", MATCH_VLE8_V, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vse8.v", MATCH_VSE8_V, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxei8.v", MATCH_VLUXEI8_V, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxei8.v", MATCH_VSUXEI8_V, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlse8.v", MATCH_VLSE8_V, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vsse8.v", MATCH_VSSE8_V, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxei8.v", MATCH_VLOXEI8_V, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxei8.v", MATCH_VSOXEI8_V, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vle8ff.v", MATCH_VLE8FF_V, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg2e8.v", MATCH_VLE8_V | SEG(2), MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg2e8.v", MATCH_VSE8_V | SEG(2), MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg2ei8.v", MATCH_VLUXEI8_V | SEG(2), MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg2ei8.v", MATCH_VSUXEI8_V | SEG(2), MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg2e8.v", MATCH_VLSE8_V | SEG(2), MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg2e8.v", MATCH_VSSE8_V | SEG(2), MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg2ei8.v", MATCH_VLOXEI8_V | SEG(2), MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg2ei8.v", MATCH_VSOXEI8_V | SEG(2), MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg2e8ff.v", MATCH_VLE8FF_V | SEG(2), MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg3e8.v", MATCH_VLE8_V | SEG(3), MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg3e8.v", MATCH_VSE8_V | SEG(3), MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg3ei8.v", MATCH_VLUXEI8_V | SEG(3), MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg3ei8.v", MATCH_VSUXEI8_V | SEG(3), MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg3e8.v", MATCH_VLSE8_V | SEG(3), MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg3e8.v", MATCH_VSSE8_V | SEG(3), MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg3ei8.v", MATCH_VLOXEI8_V | SEG(3), MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg3ei8.v", MATCH_VSOXEI8_V | SEG(3), MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg3e8ff.v", MATCH_VLE8FF_V | SEG(3), MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg4e8.v", MATCH_VLE8_V | SEG(4), MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg4e8.v", MATCH_VSE8_V | SEG(4), MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg4ei8.v", MATCH_VLUXEI8_V | SEG(4), MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg4ei8.v", MATCH_VSUXEI8_V | SEG(4), MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg4e8.v", MATCH_VLSE8_V | SEG(4), MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg4e8.v", MATCH_VSSE8_V | SEG(4), MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg4ei8.v", MATCH_VLOXEI8_V | SEG(4), MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg4ei8.v", MATCH_VSOXEI8_V | SEG(4), MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg4e8ff.v", MATCH_VLE8FF_V | SEG(4), MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg5e8.v", MATCH_VLE8_V | SEG(5), MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg5e8.v", MATCH_VSE8_V | SEG(5), MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg5ei8.v", MATCH_VLUXEI8_V | SEG(5), MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg5ei8.v", MATCH_VSUXEI8_V | SEG(5), MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg5e8.v", MATCH_VLSE8_V | SEG(5), MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg5e8.v", MATCH_VSSE8_V | SEG(5), MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg5ei8.v", MATCH_VLOXEI8_V | SEG(5), MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg5ei8.v", MATCH_VSOXEI8_V | SEG(5), MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg5e8ff.v", MATCH_VLE8FF_V | SEG(5), MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg6e8.v", MATCH_VLE8_V | SEG(6), MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg6e8.v", MATCH_VSE8_V | SEG(6), MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg6ei8.v", MATCH_VLUXEI8_V | SEG(6), MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg6ei8.v", MATCH_VSUXEI8_V | SEG(6), MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg6e8.v", MATCH_VLSE8_V | SEG(6), MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg6e8.v", MATCH_VSSE8_V | SEG(6), MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg6ei8.v", MATCH_VLOXEI8_V | SEG(6), MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg6ei8.v", MATCH_VSOXEI8_V | SEG(6), MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg6e8ff.v", MATCH_VLE8FF_V | SEG(6), MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg7e8.v", MATCH_VLE8_V | SEG(7), MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg7e8.v", MATCH_VSE8_V | SEG(7), MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg7ei8.v", MATCH_VLUXEI8_V | SEG(7), MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg7ei8.v", MATCH_VSUXEI8_V | SEG(7), MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg7e8.v", MATCH_VLSE8_V | SEG(7), MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg7e8.v", MATCH_VSSE8_V | SEG(7), MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg7ei8.v", MATCH_VLOXEI8_V | SEG(7), MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg7ei8.v", MATCH_VSOXEI8_V | SEG(7), MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg7e8ff.v", MATCH_VLE8FF_V | SEG(7), MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg8e8.v", MATCH_VLE8_V | SEG(8), MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg8e8.v", MATCH_VSE8_V | SEG(8), MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg8ei8.v", MATCH_VLUXEI8_V | SEG(8), MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg8ei8.v", MATCH_VSUXEI8_V | SEG(8), MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg8e8.v", MATCH_VLSE8_V | SEG(8), MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg8e8.v", MATCH_VSSE8_V | SEG(8), MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg8ei8.v", MATCH_VLOXEI8_V | SEG(8), MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg8ei8.v", MATCH_VSOXEI8_V | SEG(8), MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg8e8ff.v", MATCH_VLE8FF_V | SEG(8), MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vle16.v", MATCH_VLE8_V | EW16, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vse16.v", MATCH_VSE8_V | EW16, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxei16.v", MATCH_VLUXEI8_V | EW16, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxei16.v", MATCH_VSUXEI8_V | EW16, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlse16.v", MATCH_VLSE8_V | EW16, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vsse16.v", MATCH_VSSE8_V | EW16, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxei16.v", MATCH_VLOXEI8_V | EW16, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxei16.v", MATCH_VSOXEI8_V | EW16, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vle16ff.v", MATCH_VLE8FF_V | EW16, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg2e16.v", MATCH_VLE8_V | SEG(2) | EW16, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg2e16.v", MATCH_VSE8_V | SEG(2) | EW16, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg2ei16.v", MATCH_VLUXEI8_V | SEG(2) | EW16, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg2ei16.v", MATCH_VSUXEI8_V | SEG(2) | EW16, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg2e16.v", MATCH_VLSE8_V | SEG(2) | EW16, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg2e16.v", MATCH_VSSE8_V | SEG(2) | EW16, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg2ei16.v", MATCH_VLOXEI8_V | SEG(2) | EW16, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg2ei16.v", MATCH_VSOXEI8_V | SEG(2) | EW16, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg2e16ff.v", MATCH_VLE8FF_V | SEG(2) | EW16, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg3e16.v", MATCH_VLE8_V | SEG(3) | EW16, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg3e16.v", MATCH_VSE8_V | SEG(3) | EW16, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg3ei16.v", MATCH_VLUXEI8_V | SEG(3) | EW16, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg3ei16.v", MATCH_VSUXEI8_V | SEG(3) | EW16, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg3e16.v", MATCH_VLSE8_V | SEG(3) | EW16, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg3e16.v", MATCH_VSSE8_V | SEG(3) | EW16, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg3ei16.v", MATCH_VLOXEI8_V | SEG(3) | EW16, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg3ei16.v", MATCH_VSOXEI8_V | SEG(3) | EW16, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg3e16ff.v", MATCH_VLE8FF_V | SEG(3) | EW16, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg4e16.v", MATCH_VLE8_V | SEG(4) | EW16, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg4e16.v", MATCH_VSE8_V | SEG(4) | EW16, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg4ei16.v", MATCH_VLUXEI8_V | SEG(4) | EW16, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg4ei16.v", MATCH_VSUXEI8_V | SEG(4) | EW16, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg4e16.v", MATCH_VLSE8_V | SEG(4) | EW16, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg4e16.v", MATCH_VSSE8_V | SEG(4) | EW16, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg4ei16.v", MATCH_VLOXEI8_V | SEG(4) | EW16, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg4ei16.v", MATCH_VSOXEI8_V | SEG(4) | EW16, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg4e16ff.v", MATCH_VLE8FF_V | SEG(4) | EW16, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg5e16.v", MATCH_VLE8_V | SEG(5) | EW16, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg5e16.v", MATCH_VSE8_V | SEG(5) | EW16, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg5ei16.v", MATCH_VLUXEI8_V | SEG(5) | EW16, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg5ei16.v", MATCH_VSUXEI8_V | SEG(5) | EW16, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg5e16.v", MATCH_VLSE8_V | SEG(5) | EW16, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg5e16.v", MATCH_VSSE8_V | SEG(5) | EW16, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg5ei16.v", MATCH_VLOXEI8_V | SEG(5) | EW16, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg5ei16.v", MATCH_VSOXEI8_V | SEG(5) | EW16, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg5e16ff.v", MATCH_VLE8FF_V | SEG(5) | EW16, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg6e16.v", MATCH_VLE8_V | SEG(6) | EW16, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg6e16.v", MATCH_VSE8_V | SEG(6) | EW16, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg6ei16.v", MATCH_VLUXEI8_V | SEG(6) | EW16, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg6ei16.v", MATCH_VSUXEI8_V | SEG(6) | EW16, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg6e16.v", MATCH_VLSE8_V | SEG(6) | EW16, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg6e16.v", MATCH_VSSE8_V | SEG(6) | EW16, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg6ei16.v", MATCH_VLOXEI8_V | SEG(6) | EW16, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg6ei16.v", MATCH_VSOXEI8_V | SEG(6) | EW16, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg6e16ff.v", MATCH_VLE8FF_V | SEG(6) | EW16, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg7e16.v", MATCH_VLE8_V | SEG(7) | EW16, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg7e16.v", MATCH_VSE8_V | SEG(7) | EW16, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg7ei16.v", MATCH_VLUXEI8_V | SEG(7) | EW16, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg7ei16.v", MATCH_VSUXEI8_V | SEG(7) | EW16, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg7e16.v", MATCH_VLSE8_V | SEG(7) | EW16, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg7e16.v", MATCH_VSSE8_V | SEG(7) | EW16, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg7ei16.v", MATCH_VLOXEI8_V | SEG(7) | EW16, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg7ei16.v", MATCH_VSOXEI8_V | SEG(7) | EW16, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg7e16ff.v", MATCH_VLE8FF_V | SEG(7) | EW16, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg8e16.v", MATCH_VLE8_V | SEG(8) | EW16, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg8e16.v", MATCH_VSE8_V | SEG(8) | EW16, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg8ei16.v", MATCH_VLUXEI8_V | SEG(8) | EW16, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg8ei16.v", MATCH_VSUXEI8_V | SEG(8) | EW16, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg8e16.v", MATCH_VLSE8_V | SEG(8) | EW16, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg8e16.v", MATCH_VSSE8_V | SEG(8) | EW16, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg8ei16.v", MATCH_VLOXEI8_V | SEG(8) | EW16, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg8ei16.v", MATCH_VSOXEI8_V | SEG(8) | EW16, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg8e16ff.v", MATCH_VLE8FF_V | SEG(8) | EW16, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vle32.v", MATCH_VLE8_V | EW32, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vse32.v", MATCH_VSE8_V | EW32, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxei32.v", MATCH_VLUXEI8_V | EW32, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxei32.v", MATCH_VSUXEI8_V | EW32, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlse32.v", MATCH_VLSE8_V | EW32, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vsse32.v", MATCH_VSSE8_V | EW32, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxei32.v", MATCH_VLOXEI8_V | EW32, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxei32.v", MATCH_VSOXEI8_V | EW32, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vle32ff.v", MATCH_VLE8FF_V | EW32, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg2e32.v", MATCH_VLE8_V | SEG(2) | EW32, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg2e32.v", MATCH_VSE8_V | SEG(2) | EW32, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg2ei32.v", MATCH_VLUXEI8_V | SEG(2) | EW32, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg2ei32.v", MATCH_VSUXEI8_V | SEG(2) | EW32, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg2e32.v", MATCH_VLSE8_V | SEG(2) | EW32, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg2e32.v", MATCH_VSSE8_V | SEG(2) | EW32, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg2ei32.v", MATCH_VLOXEI8_V | SEG(2) | EW32, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg2ei32.v", MATCH_VSOXEI8_V | SEG(2) | EW32, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg2e32ff.v", MATCH_VLE8FF_V | SEG(2) | EW32, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg3e32.v", MATCH_VLE8_V | SEG(3) | EW32, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg3e32.v", MATCH_VSE8_V | SEG(3) | EW32, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg3ei32.v", MATCH_VLUXEI8_V | SEG(3) | EW32, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg3ei32.v", MATCH_VSUXEI8_V | SEG(3) | EW32, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg3e32.v", MATCH_VLSE8_V | SEG(3) | EW32, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg3e32.v", MATCH_VSSE8_V | SEG(3) | EW32, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg3ei32.v", MATCH_VLOXEI8_V | SEG(3) | EW32, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg3ei32.v", MATCH_VSOXEI8_V | SEG(3) | EW32, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg3e32ff.v", MATCH_VLE8FF_V | SEG(3) | EW32, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg4e32.v", MATCH_VLE8_V | SEG(4) | EW32, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg4e32.v", MATCH_VSE8_V | SEG(4) | EW32, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg4ei32.v", MATCH_VLUXEI8_V | SEG(4) | EW32, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg4ei32.v", MATCH_VSUXEI8_V | SEG(4) | EW32, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg4e32.v", MATCH_VLSE8_V | SEG(4) | EW32, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg4e32.v", MATCH_VSSE8_V | SEG(4) | EW32, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg4ei32.v", MATCH_VLOXEI8_V | SEG(4) | EW32, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg4ei32.v", MATCH_VSOXEI8_V | SEG(4) | EW32, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg4e32ff.v", MATCH_VLE8FF_V | SEG(4) | EW32, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg5e32.v", MATCH_VLE8_V | SEG(5) | EW32, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg5e32.v", MATCH_VSE8_V | SEG(5) | EW32, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg5ei32.v", MATCH_VLUXEI8_V | SEG(5) | EW32, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg5ei32.v", MATCH_VSUXEI8_V | SEG(5) | EW32, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg5e32.v", MATCH_VLSE8_V | SEG(5) | EW32, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg5e32.v", MATCH_VSSE8_V | SEG(5) | EW32, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg5ei32.v", MATCH_VLOXEI8_V | SEG(5) | EW32, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg5ei32.v", MATCH_VSOXEI8_V | SEG(5) | EW32, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg5e32ff.v", MATCH_VLE8FF_V | SEG(5) | EW32, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg6e32.v", MATCH_VLE8_V | SEG(6) | EW32, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg6e32.v", MATCH_VSE8_V | SEG(6) | EW32, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg6ei32.v", MATCH_VLUXEI8_V | SEG(6) | EW32, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg6ei32.v", MATCH_VSUXEI8_V | SEG(6) | EW32, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg6e32.v", MATCH_VLSE8_V | SEG(6) | EW32, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg6e32.v", MATCH_VSSE8_V | SEG(6) | EW32, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg6ei32.v", MATCH_VLOXEI8_V | SEG(6) | EW32, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg6ei32.v", MATCH_VSOXEI8_V | SEG(6) | EW32, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg6e32ff.v", MATCH_VLE8FF_V | SEG(6) | EW32, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg7e32.v", MATCH_VLE8_V | SEG(7) | EW32, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg7e32.v", MATCH_VSE8_V | SEG(7) | EW32, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg7ei32.v", MATCH_VLUXEI8_V | SEG(7) | EW32, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg7ei32.v", MATCH_VSUXEI8_V | SEG(7) | EW32, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg7e32.v", MATCH_VLSE8_V | SEG(7) | EW32, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg7e32.v", MATCH_VSSE8_V | SEG(7) | EW32, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg7ei32.v", MATCH_VLOXEI8_V | SEG(7) | EW32, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg7ei32.v", MATCH_VSOXEI8_V | SEG(7) | EW32, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg7e32ff.v", MATCH_VLE8FF_V | SEG(7) | EW32, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg8e32.v", MATCH_VLE8_V | SEG(8) | EW32, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg8e32.v", MATCH_VSE8_V | SEG(8) | EW32, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg8ei32.v", MATCH_VLUXEI8_V | SEG(8) | EW32, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg8ei32.v", MATCH_VSUXEI8_V | SEG(8) | EW32, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg8e32.v", MATCH_VLSE8_V | SEG(8) | EW32, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg8e32.v", MATCH_VSSE8_V | SEG(8) | EW32, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg8ei32.v", MATCH_VLOXEI8_V | SEG(8) | EW32, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg8ei32.v", MATCH_VSOXEI8_V | SEG(8) | EW32, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg8e32ff.v", MATCH_VLE8FF_V | SEG(8) | EW32, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vle64.v", MATCH_VLE8_V | EW64, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vse64.v", MATCH_VSE8_V | EW64, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxei64.v", MATCH_VLUXEI8_V | EW64, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxei64.v", MATCH_VSUXEI8_V | EW64, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlse64.v", MATCH_VLSE8_V | EW64, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vsse64.v", MATCH_VSSE8_V | EW64, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxei64.v", MATCH_VLOXEI8_V | EW64, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxei64.v", MATCH_VSOXEI8_V | EW64, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vle64ff.v", MATCH_VLE8FF_V | EW64, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg2e64.v", MATCH_VLE8_V | SEG(2) | EW64, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg2e64.v", MATCH_VSE8_V | SEG(2) | EW64, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg2ei64.v", MATCH_VLUXEI8_V | SEG(2) | EW64, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg2ei64.v", MATCH_VSUXEI8_V | SEG(2) | EW64, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg2e64.v", MATCH_VLSE8_V | SEG(2) | EW64, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg2e64.v", MATCH_VSSE8_V | SEG(2) | EW64, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg2ei64.v", MATCH_VLOXEI8_V | SEG(2) | EW64, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg2ei64.v", MATCH_VSOXEI8_V | SEG(2) | EW64, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg2e64ff.v", MATCH_VLE8FF_V | SEG(2) | EW64, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg3e64.v", MATCH_VLE8_V | SEG(3) | EW64, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg3e64.v", MATCH_VSE8_V | SEG(3) | EW64, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg3ei64.v", MATCH_VLUXEI8_V | SEG(3) | EW64, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg3ei64.v", MATCH_VSUXEI8_V | SEG(3) | EW64, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg3e64.v", MATCH_VLSE8_V | SEG(3) | EW64, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg3e64.v", MATCH_VSSE8_V | SEG(3) | EW64, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg3ei64.v", MATCH_VLOXEI8_V | SEG(3) | EW64, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg3ei64.v", MATCH_VSOXEI8_V | SEG(3) | EW64, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg3e64ff.v", MATCH_VLE8FF_V | SEG(3) | EW64, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg4e64.v", MATCH_VLE8_V | SEG(4) | EW64, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg4e64.v", MATCH_VSE8_V | SEG(4) | EW64, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg4ei64.v", MATCH_VLUXEI8_V | SEG(4) | EW64, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg4ei64.v", MATCH_VSUXEI8_V | SEG(4) | EW64, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg4e64.v", MATCH_VLSE8_V | SEG(4) | EW64, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg4e64.v", MATCH_VSSE8_V | SEG(4) | EW64, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg4ei64.v", MATCH_VLOXEI8_V | SEG(4) | EW64, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg4ei64.v", MATCH_VSOXEI8_V | SEG(4) | EW64, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg4e64ff.v", MATCH_VLE8FF_V | SEG(4) | EW64, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg5e64.v", MATCH_VLE8_V | SEG(5) | EW64, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg5e64.v", MATCH_VSE8_V | SEG(5) | EW64, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg5ei64.v", MATCH_VLUXEI8_V | SEG(5) | EW64, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg5ei64.v", MATCH_VSUXEI8_V | SEG(5) | EW64, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg5e64.v", MATCH_VLSE8_V | SEG(5) | EW64, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg5e64.v", MATCH_VSSE8_V | SEG(5) | EW64, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg5ei64.v", MATCH_VLOXEI8_V | SEG(5) | EW64, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg5ei64.v", MATCH_VSOXEI8_V | SEG(5) | EW64, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg5e64ff.v", MATCH_VLE8FF_V | SEG(5) | EW64, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg6e64.v", MATCH_VLE8_V | SEG(6) | EW64, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg6e64.v", MATCH_VSE8_V | SEG(6) | EW64, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg6ei64.v", MATCH_VLUXEI8_V | SEG(6) | EW64, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg6ei64.v", MATCH_VSUXEI8_V | SEG(6) | EW64, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg6e64.v", MATCH_VLSE8_V | SEG(6) | EW64, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg6e64.v", MATCH_VSSE8_V | SEG(6) | EW64, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg6ei64.v", MATCH_VLOXEI8_V | SEG(6) | EW64, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg6ei64.v", MATCH_VSOXEI8_V | SEG(6) | EW64, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg6e64ff.v", MATCH_VLE8FF_V | SEG(6) | EW64, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg7e64.v", MATCH_VLE8_V | SEG(7) | EW64, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg7e64.v", MATCH_VSE8_V | SEG(7) | EW64, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg7ei64.v", MATCH_VLUXEI8_V | SEG(7) | EW64, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg7ei64.v", MATCH_VSUXEI8_V | SEG(7) | EW64, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg7e64.v", MATCH_VLSE8_V | SEG(7) | EW64, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg7e64.v", MATCH_VSSE8_V | SEG(7) | EW64, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg7ei64.v", MATCH_VLOXEI8_V | SEG(7) | EW64, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg7ei64.v", MATCH_VSOXEI8_V | SEG(7) | EW64, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg7e64ff.v", MATCH_VLE8FF_V | SEG(7) | EW64, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg8e64.v", MATCH_VLE8_V | SEG(8) | EW64, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg8e64.v", MATCH_VSE8_V | SEG(8) | EW64, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg8ei64.v", MATCH_VLUXEI8_V | SEG(8) | EW64, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg8ei64.v", MATCH_VSUXEI8_V | SEG(8) | EW64, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg8e64.v", MATCH_VLSE8_V | SEG(8) | EW64, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg8e64.v", MATCH_VSSE8_V | SEG(8) | EW64, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg8ei64.v", MATCH_VLOXEI8_V | SEG(8) | EW64, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg8ei64.v", MATCH_VSOXEI8_V | SEG(8) | EW64, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg8e64ff.v", MATCH_VLE8FF_V | SEG(8) | EW64, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vle128.v", MATCH_VLE8_V | EW128, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vse128.v", MATCH_VSE8_V | EW128, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxei128.v", MATCH_VLUXEI8_V | EW128, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxei128.v", MATCH_VSUXEI8_V | EW128, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlse128.v", MATCH_VLSE8_V | EW128, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vsse128.v", MATCH_VSSE8_V | EW128, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxei128.v", MATCH_VLOXEI8_V | EW128, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxei128.v", MATCH_VSOXEI8_V | EW128, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vle128ff.v", MATCH_VLE8FF_V | EW128, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg2e128.v", MATCH_VLE8_V | SEG(2) | EW128, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg2e128.v", MATCH_VSE8_V | SEG(2) | EW128, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg2ei128.v", MATCH_VLUXEI8_V | SEG(2) | EW128, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg2ei128.v", MATCH_VSUXEI8_V | SEG(2) | EW128, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg2e128.v", MATCH_VLSE8_V | SEG(2) | EW128, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg2e128.v", MATCH_VSSE8_V | SEG(2) | EW128, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg2ei128.v", MATCH_VLOXEI8_V | SEG(2) | EW128, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg2ei128.v", MATCH_VSOXEI8_V | SEG(2) | EW128, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg2e128ff.v", MATCH_VLE8FF_V | SEG(2) | EW128, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg3e128.v", MATCH_VLE8_V | SEG(3) | EW128, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg3e128.v", MATCH_VSE8_V | SEG(3) | EW128, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg3ei128.v", MATCH_VLUXEI8_V | SEG(3) | EW128, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg3ei128.v", MATCH_VSUXEI8_V | SEG(3) | EW128, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg3e128.v", MATCH_VLSE8_V | SEG(3) | EW128, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg3e128.v", MATCH_VSSE8_V | SEG(3) | EW128, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg3ei128.v", MATCH_VLOXEI8_V | SEG(3) | EW128, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg3ei128.v", MATCH_VSOXEI8_V | SEG(3) | EW128, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg3e128ff.v", MATCH_VLE8FF_V | SEG(3) | EW128, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg4e128.v", MATCH_VLE8_V | SEG(4) | EW128, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg4e128.v", MATCH_VSE8_V | SEG(4) | EW128, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg4ei128.v", MATCH_VLUXEI8_V | SEG(4) | EW128, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg4ei128.v", MATCH_VSUXEI8_V | SEG(4) | EW128, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg4e128.v", MATCH_VLSE8_V | SEG(4) | EW128, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg4e128.v", MATCH_VSSE8_V | SEG(4) | EW128, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg4ei128.v", MATCH_VLOXEI8_V | SEG(4) | EW128, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg4ei128.v", MATCH_VSOXEI8_V | SEG(4) | EW128, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg4e128ff.v", MATCH_VLE8FF_V | SEG(4) | EW128, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg5e128.v", MATCH_VLE8_V | SEG(5) | EW128, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg5e128.v", MATCH_VSE8_V | SEG(5) | EW128, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg5ei128.v", MATCH_VLUXEI8_V | SEG(5) | EW128, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg5ei128.v", MATCH_VSUXEI8_V | SEG(5) | EW128, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg5e128.v", MATCH_VLSE8_V | SEG(5) | EW128, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg5e128.v", MATCH_VSSE8_V | SEG(5) | EW128, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg5ei128.v", MATCH_VLOXEI8_V | SEG(5) | EW128, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg5ei128.v", MATCH_VSOXEI8_V | SEG(5) | EW128, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg5e128ff.v", MATCH_VLE8FF_V | SEG(5) | EW128, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg6e128.v", MATCH_VLE8_V | SEG(6) | EW128, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg6e128.v", MATCH_VSE8_V | SEG(6) | EW128, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg6ei128.v", MATCH_VLUXEI8_V | SEG(6) | EW128, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg6ei128.v", MATCH_VSUXEI8_V | SEG(6) | EW128, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg6e128.v", MATCH_VLSE8_V | SEG(6) | EW128, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg6e128.v", MATCH_VSSE8_V | SEG(6) | EW128, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg6ei128.v", MATCH_VLOXEI8_V | SEG(6) | EW128, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg6ei128.v", MATCH_VSOXEI8_V | SEG(6) | EW128, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg6e128ff.v", MATCH_VLE8FF_V | SEG(6) | EW128, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg7e128.v", MATCH_VLE8_V | SEG(7) | EW128, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg7e128.v", MATCH_VSE8_V | SEG(7) | EW128, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg7ei128.v", MATCH_VLUXEI8_V | SEG(7) | EW128, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg7ei128.v", MATCH_VSUXEI8_V | SEG(7) | EW128, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg7e128.v", MATCH_VLSE8_V | SEG(7) | EW128, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg7e128.v", MATCH_VSSE8_V | SEG(7) | EW128, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg7ei128.v", MATCH_VLOXEI8_V | SEG(7) | EW128, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg7ei128.v", MATCH_VSOXEI8_V | SEG(7) | EW128, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg7e128ff.v", MATCH_VLE8FF_V | SEG(7) | EW128, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg8e128.v", MATCH_VLE8_V | SEG(8) | EW128, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg8e128.v", MATCH_VSE8_V | SEG(8) | EW128, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg8ei128.v", MATCH_VLUXEI8_V | SEG(8) | EW128, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg8ei128.v", MATCH_VSUXEI8_V | SEG(8) | EW128, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg8e128.v", MATCH_VLSE8_V | SEG(8) | EW128, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg8e128.v", MATCH_VSSE8_V | SEG(8) | EW128, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg8ei128.v", MATCH_VLOXEI8_V | SEG(8) | EW128, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg8ei128.v", MATCH_VSOXEI8_V | SEG(8) | EW128, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg8e128ff.v", MATCH_VLE8FF_V | SEG(8) | EW128, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vle256.v", MATCH_VLE8_V | EW256, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vse256.v", MATCH_VSE8_V | EW256, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxei256.v", MATCH_VLUXEI8_V | EW256, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxei256.v", MATCH_VSUXEI8_V | EW256, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlse256.v", MATCH_VLSE8_V | EW256, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vsse256.v", MATCH_VSSE8_V | EW256, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxei256.v", MATCH_VLOXEI8_V | EW256, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxei256.v", MATCH_VSOXEI8_V | EW256, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vle256ff.v", MATCH_VLE8FF_V | EW256, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg2e256.v", MATCH_VLE8_V | SEG(2) | EW256, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg2e256.v", MATCH_VSE8_V | SEG(2) | EW256, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg2ei256.v", MATCH_VLUXEI8_V | SEG(2) | EW256, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg2ei256.v", MATCH_VSUXEI8_V | SEG(2) | EW256, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg2e256.v", MATCH_VLSE8_V | SEG(2) | EW256, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg2e256.v", MATCH_VSSE8_V | SEG(2) | EW256, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg2ei256.v", MATCH_VLOXEI8_V | SEG(2) | EW256, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg2ei256.v", MATCH_VSOXEI8_V | SEG(2) | EW256, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg2e256ff.v", MATCH_VLE8FF_V | SEG(2) | EW256, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg3e256.v", MATCH_VLE8_V | SEG(3) | EW256, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg3e256.v", MATCH_VSE8_V | SEG(3) | EW256, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg3ei256.v", MATCH_VLUXEI8_V | SEG(3) | EW256, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg3ei256.v", MATCH_VSUXEI8_V | SEG(3) | EW256, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg3e256.v", MATCH_VLSE8_V | SEG(3) | EW256, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg3e256.v", MATCH_VSSE8_V | SEG(3) | EW256, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg3ei256.v", MATCH_VLOXEI8_V | SEG(3) | EW256, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg3ei256.v", MATCH_VSOXEI8_V | SEG(3) | EW256, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg3e256ff.v", MATCH_VLE8FF_V | SEG(3) | EW256, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg4e256.v", MATCH_VLE8_V | SEG(4) | EW256, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg4e256.v", MATCH_VSE8_V | SEG(4) | EW256, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg4ei256.v", MATCH_VLUXEI8_V | SEG(4) | EW256, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg4ei256.v", MATCH_VSUXEI8_V | SEG(4) | EW256, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg4e256.v", MATCH_VLSE8_V | SEG(4) | EW256, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg4e256.v", MATCH_VSSE8_V | SEG(4) | EW256, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg4ei256.v", MATCH_VLOXEI8_V | SEG(4) | EW256, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg4ei256.v", MATCH_VSOXEI8_V | SEG(4) | EW256, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg4e256ff.v", MATCH_VLE8FF_V | SEG(4) | EW256, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg5e256.v", MATCH_VLE8_V | SEG(5) | EW256, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg5e256.v", MATCH_VSE8_V | SEG(5) | EW256, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg5ei256.v", MATCH_VLUXEI8_V | SEG(5) | EW256, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg5ei256.v", MATCH_VSUXEI8_V | SEG(5) | EW256, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg5e256.v", MATCH_VLSE8_V | SEG(5) | EW256, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg5e256.v", MATCH_VSSE8_V | SEG(5) | EW256, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg5ei256.v", MATCH_VLOXEI8_V | SEG(5) | EW256, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg5ei256.v", MATCH_VSOXEI8_V | SEG(5) | EW256, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg5e256ff.v", MATCH_VLE8FF_V | SEG(5) | EW256, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg6e256.v", MATCH_VLE8_V | SEG(6) | EW256, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg6e256.v", MATCH_VSE8_V | SEG(6) | EW256, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg6ei256.v", MATCH_VLUXEI8_V | SEG(6) | EW256, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg6ei256.v", MATCH_VSUXEI8_V | SEG(6) | EW256, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg6e256.v", MATCH_VLSE8_V | SEG(6) | EW256, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg6e256.v", MATCH_VSSE8_V | SEG(6) | EW256, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg6ei256.v", MATCH_VLOXEI8_V | SEG(6) | EW256, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg6ei256.v", MATCH_VSOXEI8_V | SEG(6) | EW256, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg6e256ff.v", MATCH_VLE8FF_V | SEG(6) | EW256, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg7e256.v", MATCH_VLE8_V | SEG(7) | EW256, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg7e256.v", MATCH_VSE8_V | SEG(7) | EW256, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg7ei256.v", MATCH_VLUXEI8_V | SEG(7) | EW256, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg7ei256.v", MATCH_VSUXEI8_V | SEG(7) | EW256, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg7e256.v", MATCH_VLSE8_V | SEG(7) | EW256, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg7e256.v", MATCH_VSSE8_V | SEG(7) | EW256, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg7ei256.v", MATCH_VLOXEI8_V | SEG(7) | EW256, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg7ei256.v", MATCH_VSOXEI8_V | SEG(7) | EW256, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg7e256ff.v", MATCH_VLE8FF_V | SEG(7) | EW256, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg8e256.v", MATCH_VLE8_V | SEG(8) | EW256, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg8e256.v", MATCH_VSE8_V | SEG(8) | EW256, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg8ei256.v", MATCH_VLUXEI8_V | SEG(8) | EW256, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg8ei256.v", MATCH_VSUXEI8_V | SEG(8) | EW256, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg8e256.v", MATCH_VLSE8_V | SEG(8) | EW256, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg8e256.v", MATCH_VSSE8_V | SEG(8) | EW256, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg8ei256.v", MATCH_VLOXEI8_V | SEG(8) | EW256, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg8ei256.v", MATCH_VSOXEI8_V | SEG(8) | EW256, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg8e256ff.v", MATCH_VLE8FF_V | SEG(8) | EW256, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vle512.v", MATCH_VLE8_V | EW512, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vse512.v", MATCH_VSE8_V | EW512, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxei512.v", MATCH_VLUXEI8_V | EW512, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxei512.v", MATCH_VSUXEI8_V | EW512, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlse512.v", MATCH_VLSE8_V | EW512, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vsse512.v", MATCH_VSSE8_V | EW512, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxei512.v", MATCH_VLOXEI8_V | EW512, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxei512.v", MATCH_VSOXEI8_V | EW512, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vle512ff.v", MATCH_VLE8FF_V | EW512, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg2e512.v", MATCH_VLE8_V | SEG(2) | EW512, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg2e512.v", MATCH_VSE8_V | SEG(2) | EW512, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg2ei512.v", MATCH_VLUXEI8_V | SEG(2) | EW512, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg2ei512.v", MATCH_VSUXEI8_V | SEG(2) | EW512, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg2e512.v", MATCH_VLSE8_V | SEG(2) | EW512, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg2e512.v", MATCH_VSSE8_V | SEG(2) | EW512, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg2ei512.v", MATCH_VLOXEI8_V | SEG(2) | EW512, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg2ei512.v", MATCH_VSOXEI8_V | SEG(2) | EW512, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg2e512ff.v", MATCH_VLE8FF_V | SEG(2) | EW512, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg3e512.v", MATCH_VLE8_V | SEG(3) | EW512, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg3e512.v", MATCH_VSE8_V | SEG(3) | EW512, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg3ei512.v", MATCH_VLUXEI8_V | SEG(3) | EW512, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg3ei512.v", MATCH_VSUXEI8_V | SEG(3) | EW512, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg3e512.v", MATCH_VLSE8_V | SEG(3) | EW512, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg3e512.v", MATCH_VSSE8_V | SEG(3) | EW512, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg3ei512.v", MATCH_VLOXEI8_V | SEG(3) | EW512, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg3ei512.v", MATCH_VSOXEI8_V | SEG(3) | EW512, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg3e512ff.v", MATCH_VLE8FF_V | SEG(3) | EW512, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg4e512.v", MATCH_VLE8_V | SEG(4) | EW512, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg4e512.v", MATCH_VSE8_V | SEG(4) | EW512, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg4ei512.v", MATCH_VLUXEI8_V | SEG(4) | EW512, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg4ei512.v", MATCH_VSUXEI8_V | SEG(4) | EW512, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg4e512.v", MATCH_VLSE8_V | SEG(4) | EW512, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg4e512.v", MATCH_VSSE8_V | SEG(4) | EW512, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg4ei512.v", MATCH_VLOXEI8_V | SEG(4) | EW512, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg4ei512.v", MATCH_VSOXEI8_V | SEG(4) | EW512, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg4e512ff.v", MATCH_VLE8FF_V | SEG(4) | EW512, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg5e512.v", MATCH_VLE8_V | SEG(5) | EW512, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg5e512.v", MATCH_VSE8_V | SEG(5) | EW512, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg5ei512.v", MATCH_VLUXEI8_V | SEG(5) | EW512, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg5ei512.v", MATCH_VSUXEI8_V | SEG(5) | EW512, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg5e512.v", MATCH_VLSE8_V | SEG(5) | EW512, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg5e512.v", MATCH_VSSE8_V | SEG(5) | EW512, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg5ei512.v", MATCH_VLOXEI8_V | SEG(5) | EW512, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg5ei512.v", MATCH_VSOXEI8_V | SEG(5) | EW512, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg5e512ff.v", MATCH_VLE8FF_V | SEG(5) | EW512, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg6e512.v", MATCH_VLE8_V | SEG(6) | EW512, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg6e512.v", MATCH_VSE8_V | SEG(6) | EW512, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg6ei512.v", MATCH_VLUXEI8_V | SEG(6) | EW512, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg6ei512.v", MATCH_VSUXEI8_V | SEG(6) | EW512, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg6e512.v", MATCH_VLSE8_V | SEG(6) | EW512, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg6e512.v", MATCH_VSSE8_V | SEG(6) | EW512, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg6ei512.v", MATCH_VLOXEI8_V | SEG(6) | EW512, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg6ei512.v", MATCH_VSOXEI8_V | SEG(6) | EW512, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg6e512ff.v", MATCH_VLE8FF_V | SEG(6) | EW512, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg7e512.v", MATCH_VLE8_V | SEG(7) | EW512, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg7e512.v", MATCH_VSE8_V | SEG(7) | EW512, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg7ei512.v", MATCH_VLUXEI8_V | SEG(7) | EW512, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg7ei512.v", MATCH_VSUXEI8_V | SEG(7) | EW512, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg7e512.v", MATCH_VLSE8_V | SEG(7) | EW512, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg7e512.v", MATCH_VSSE8_V | SEG(7) | EW512, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg7ei512.v", MATCH_VLOXEI8_V | SEG(7) | EW512, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg7ei512.v", MATCH_VSOXEI8_V | SEG(7) | EW512, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg7e512ff.v", MATCH_VLE8FF_V | SEG(7) | EW512, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg8e512.v", MATCH_VLE8_V | SEG(8) | EW512, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg8e512.v", MATCH_VSE8_V | SEG(8) | EW512, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg8ei512.v", MATCH_VLUXEI8_V | SEG(8) | EW512, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg8ei512.v", MATCH_VSUXEI8_V | SEG(8) | EW512, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg8e512.v", MATCH_VLSE8_V | SEG(8) | EW512, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg8e512.v", MATCH_VSSE8_V | SEG(8) | EW512, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg8ei512.v", MATCH_VLOXEI8_V | SEG(8) | EW512, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg8ei512.v", MATCH_VSOXEI8_V | SEG(8) | EW512, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg8e512ff.v", MATCH_VLE8FF_V | SEG(8) | EW512, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vle1024.v", MATCH_VLE8_V | EW1024, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vse1024.v", MATCH_VSE8_V | EW1024, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxei1024.v", MATCH_VLUXEI8_V | EW1024, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxei1024.v", MATCH_VSUXEI8_V | EW1024, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlse1024.v", MATCH_VLSE8_V | EW1024, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vsse1024.v", MATCH_VSSE8_V | EW1024, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxei1024.v", MATCH_VLOXEI8_V | EW1024, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxei1024.v", MATCH_VSOXEI8_V | EW1024, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vle1024ff.v", MATCH_VLE8FF_V | EW1024, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg2e1024.v", MATCH_VLE8_V | SEG(2) | EW1024, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg2e1024.v", MATCH_VSE8_V | SEG(2) | EW1024, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg2ei1024.v", MATCH_VLUXEI8_V | SEG(2) | EW1024, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg2ei1024.v", MATCH_VSUXEI8_V | SEG(2) | EW1024, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg2e1024.v", MATCH_VLSE8_V | SEG(2) | EW1024, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg2e1024.v", MATCH_VSSE8_V | SEG(2) | EW1024, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg2ei1024.v", MATCH_VLOXEI8_V | SEG(2) | EW1024, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg2ei1024.v", MATCH_VSOXEI8_V | SEG(2) | EW1024, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg2e1024ff.v", MATCH_VLE8FF_V | SEG(2) | EW1024, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg3e1024.v", MATCH_VLE8_V | SEG(3) | EW1024, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg3e1024.v", MATCH_VSE8_V | SEG(3) | EW1024, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg3ei1024.v", MATCH_VLUXEI8_V | SEG(3) | EW1024, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg3ei1024.v", MATCH_VSUXEI8_V | SEG(3) | EW1024, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg3e1024.v", MATCH_VLSE8_V | SEG(3) | EW1024, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg3e1024.v", MATCH_VSSE8_V | SEG(3) | EW1024, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg3ei1024.v", MATCH_VLOXEI8_V | SEG(3) | EW1024, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg3ei1024.v", MATCH_VSOXEI8_V | SEG(3) | EW1024, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg3e1024ff.v", MATCH_VLE8FF_V | SEG(3) | EW1024, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg4e1024.v", MATCH_VLE8_V | SEG(4) | EW1024, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg4e1024.v", MATCH_VSE8_V | SEG(4) | EW1024, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg4ei1024.v", MATCH_VLUXEI8_V | SEG(4) | EW1024, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg4ei1024.v", MATCH_VSUXEI8_V | SEG(4) | EW1024, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg4e1024.v", MATCH_VLSE8_V | SEG(4) | EW1024, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg4e1024.v", MATCH_VSSE8_V | SEG(4) | EW1024, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg4ei1024.v", MATCH_VLOXEI8_V | SEG(4) | EW1024, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg4ei1024.v", MATCH_VSOXEI8_V | SEG(4) | EW1024, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg4e1024ff.v", MATCH_VLE8FF_V | SEG(4) | EW1024, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg5e1024.v", MATCH_VLE8_V | SEG(5) | EW1024, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg5e1024.v", MATCH_VSE8_V | SEG(5) | EW1024, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg5ei1024.v", MATCH_VLUXEI8_V | SEG(5) | EW1024, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg5ei1024.v", MATCH_VSUXEI8_V | SEG(5) | EW1024, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg5e1024.v", MATCH_VLSE8_V | SEG(5) | EW1024, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg5e1024.v", MATCH_VSSE8_V | SEG(5) | EW1024, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg5ei1024.v", MATCH_VLOXEI8_V | SEG(5) | EW1024, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg5ei1024.v", MATCH_VSOXEI8_V | SEG(5) | EW1024, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg5e1024ff.v", MATCH_VLE8FF_V | SEG(5) | EW1024, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg6e1024.v", MATCH_VLE8_V | SEG(6) | EW1024, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg6e1024.v", MATCH_VSE8_V | SEG(6) | EW1024, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg6ei1024.v", MATCH_VLUXEI8_V | SEG(6) | EW1024, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg6ei1024.v", MATCH_VSUXEI8_V | SEG(6) | EW1024, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg6e1024.v", MATCH_VLSE8_V | SEG(6) | EW1024, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg6e1024.v", MATCH_VSSE8_V | SEG(6) | EW1024, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg6ei1024.v", MATCH_VLOXEI8_V | SEG(6) | EW1024, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg6ei1024.v", MATCH_VSOXEI8_V | SEG(6) | EW1024, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg6e1024ff.v", MATCH_VLE8FF_V | SEG(6) | EW1024, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg7e1024.v", MATCH_VLE8_V | SEG(7) | EW1024, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg7e1024.v", MATCH_VSE8_V | SEG(7) | EW1024, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg7ei1024.v", MATCH_VLUXEI8_V | SEG(7) | EW1024, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg7ei1024.v", MATCH_VSUXEI8_V | SEG(7) | EW1024, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg7e1024.v", MATCH_VLSE8_V | SEG(7) | EW1024, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg7e1024.v", MATCH_VSSE8_V | SEG(7) | EW1024, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg7ei1024.v", MATCH_VLOXEI8_V | SEG(7) | EW1024, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg7ei1024.v", MATCH_VSOXEI8_V | SEG(7) | EW1024, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg7e1024ff.v", MATCH_VLE8FF_V | SEG(7) | EW1024, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},
  {"vlseg8e1024.v", MATCH_VLE8_V | SEG(8) | EW1024, MASK_VLE8_V | MASK_NF, "A(?k", ANY_V},
  {"vsseg8e1024.v", MATCH_VSE8_V | SEG(8) | EW1024, MASK_VSE8_V | MASK_NF, "G(?k", ANY_V},
  {"vluxseg8ei1024.v", MATCH_VLUXEI8_V | SEG(8) | EW1024, MASK_VLUXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsuxseg8ei1024.v", MATCH_VSUXEI8_V | SEG(8) | EW1024, MASK_VSUXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlsseg8e1024.v", MATCH_VLSE8_V | SEG(8) | EW1024, MASK_VLSE8_V | MASK_NF, "A(t?k", ANY_V},
  {"vssseg8e1024.v", MATCH_VSSE8_V | SEG(8) | EW1024, MASK_VSSE8_V | MASK_NF, "G(t?k", ANY_V},
  {"vloxseg8ei1024.v", MATCH_VLOXEI8_V | SEG(8) | EW1024, MASK_VLOXEI8_V | MASK_NF, "A(C?k", ANY_V},
  {"vsoxseg8ei1024.v", MATCH_VSOXEI8_V | SEG(8) | EW1024, MASK_VSOXEI8_V | MASK_NF, "G(C?k", ANY_V},
  {"vlseg8e1024ff.v", MATCH_VLE8FF_V | SEG(8) | EW1024, MASK_VLE8FF_V | MASK_NF, "A(?k", ANY_V},

  // zcmop_insns
  INSN(c_mop_1, "", EXT_ZCMOP, ANY_XLEN, NO_ZICFISS),
  INSN(c_mop_3, "", EXT_ZCMOP),
  INSN(c_mop_5, "", EXT_ZCMOP, ANY_XLEN, NO_ZICFISS),
  INSN(c_mop_7, "", EXT_ZCMOP),
  INSN(c_mop_9, "", EXT_ZCMOP),
  INSN(c_mop_11, "", EXT_ZCMOP),
  INSN(c_mop_13, "", EXT_ZCMOP),
  INSN(c_mop_15, "", EXT_ZCMOP),
  // scalar crypto: aes64ks1i, aes32 variants
  INSN(aes64ks1i, "ds+", ZKND_OR_ZKNE, RV64),
  INSN(aes32dsi, "dst-", EXT_ZKND, RV32),
  INSN(aes32dsmi, "dst-", EXT_ZKND, RV32),
  INSN(aes32esi, "dst-", EXT_ZKNE, RV32),
  INSN(aes32esmi, "dst-", EXT_ZKNE, RV32),
};
#undef INSN

// Zfinx: FP instructions take integer registers instead. Loads, stores and
// FP-specific operands (rm, fli) are unaffected.
static const char *zfinx_fmt(const char *fmt)
{
  static const struct { const char *f, *x; } map[] = {
    {"DST", "dst"}, {"DS", "ds"}, {"DSTR", "dstr"},
    {"dS", "ds"}, {"dST", "dst"}, {"Ds", "ds"},
  };
  for (const auto& m : map)
    if (strcmp(fmt, m.f) == 0)
      return m.x;
  return fmt;
}

// Does this FP operation have an rm field (bits 14:12 not part of its
// opcode)? Its rounding mode is then printed as an optional last operand.
static bool has_rm(const disasm_opcode_t& op)
{
  switch (op.match & 0x7f) {
    case 0x43: case 0x47: case 0x4b: case 0x4f:  // FMADD, FMSUB, FNMSUB, FNMADD
    case 0x53:                                   // OP-FP
      return !(op.mask & 0x7000);
  }
  return false;
}

// Conversions that are always exact. The rounding mode cannot change their
// result, and software should encode RNE (f-st-ext.adoc, "Some instructions,
// including widening conversions, have the rm field but are nevertheless
// mathematically unaffected by the rounding mode").
static bool rm_unaffected(const char *name)
{
  static const char *const exact[] = {
    "fcvt_d_s", "fcvt_d_w", "fcvt_d_wu", "fcvt_q_s", "fcvt_q_d", "fcvt_q_w",
    "fcvt_q_wu", "fcvt_q_l", "fcvt_q_lu", "fcvt_s_h", "fcvt_d_h", "fcvt_q_h",
    "fcvt_s_bf16",
  };
  for (const char *e : exact)
    if (strcmp(name, e) == 0)
      return true;
  return false;
}

void disassembler_t::add_instructions(const isa_parser_t* isa, bool strict)
{
  const bool zfinx = isa->extension_enabled(EXT_ZFINX);
  // On RV32 a shift amount is 5 bits, so its MSB (bit 25, or bit 12 for RVC)
  // is reserved. The non-strict pass keeps accepting the XLEN=64 encodings.
  const bool rv32_shamt = strict && isa->get_max_xlen() != 64;

  // Flat table iteration (like binutils riscv_opcodes[])
  for (const auto& op : all_insns) {
    if (!op.enabled(isa, strict))
      continue;
    const bool xlen_shamt = strchr(op.fmt, '~') || strchr(op.fmt, 'h');
    // The non-strict pass skips what the strict pass already added with the
    // same match and mask: lookup always finds the strict entry first.
    if (!strict && op.enabled(isa, true) && !(xlen_shamt && isa->get_max_xlen() != 64))
      continue;
    uint32_t mask = op.mask;
    if (rv32_shamt && strchr(op.fmt, '~')) mask |= 1U << 25;
    if (rv32_shamt && strchr(op.fmt, 'h')) mask |= 1U << 12;
    std::vector<const arg_t*> args = parse_fmt(zfinx ? zfinx_fmt(op.fmt) : op.fmt);
    if (has_rm(op)) {
      args.push_back(nullptr);  // optional
      args.push_back(rm_unaffected(op.name) ? static_cast<const arg_t*>(&rm_exact) : &rm_opt);
    }
    add_insn(new disasm_insn_t(op.name, op.match, mask, std::move(args)));
  }
}

static void NOINLINE add_unknown_insns(disassembler_t* d)
{
  // provide a default disassembly for all instructions as a fallback
  static const struct { const char *name; uint32_t match, mask; } insns[] = {
    #define DECLARE_INSN(code, match, mask) {#code " (args unknown)", match, mask},
    #include "encoding.h"
    #undef DECLARE_INSN
  };
  for (const auto& i : insns)
    d->add_insn(new disasm_insn_t(i.name, i.match, i.mask, {}));
}

disassembler_t::disassembler_t(const isa_parser_t *isa, bool strict)
{
  // highest priority: instructions explicitly enabled
  add_instructions(isa, true);

  if (!strict) {
    // next-highest priority: other instructions in same base ISA
    add_instructions(isa, false);

    // finally: instructions with known opcodes but unknown arguments
    add_unknown_insns(this);
  }

  // Now, reverse the lists, because we search them back-to-front (so that
  // custom instructions later added with add_insn have highest priority).
  for (size_t i = 0; i < HASH_SIZE+1; i++)
    std::reverse(chain[i].begin(), chain[i].end());

  build_index();
}

void disassembler_t::build_probe_list(size_t idx)
{
  // chain[idx] in probe order, minus entries that can never match first:
  // repeats of an earlier (match, mask), such as the non-strict pass's copies
  // and the "(args unknown)" fallbacks, and entries whose match has bits
  // outside their mask.
  const auto& c = chain[idx];
  std::vector<std::pair<uint64_t, size_t>> order;  // (mask:match, position)
  order.reserve(c.size());
  for (size_t i = 0; i < c.size(); i++) {
    const disasm_insn_t* insn = c[c.size() - 1 - i];
    if (!(insn->get_match() & ~insn->get_mask()))
      order.push_back({uint64_t(insn->get_mask()) << 32 | insn->get_match(), i});
  }
  std::sort(order.begin(), order.end());
  std::vector<bool> keep(c.size());
  for (size_t i = 0; i < order.size(); i++)
    if (i == 0 || order[i].first != order[i - 1].first)
      keep[order[i].second] = true;

  auto& list = probe_list[idx];
  list.clear();
  for (size_t i = 0; i < c.size(); i++)
    if (keep[i]) {
      const disasm_insn_t* insn = c[c.size() - 1 - i];
      list.push_back({insn->get_mask(), insn->get_match(), insn});
    }
}

void disassembler_t::build_bucket(size_t k)
{
  // Visit the chains in the order lookup used to probe them (opcode chain,
  // then RVC chain) and keep the entries that can match an instruction with
  // this key. The catch-all chain, probed last, stays out of the index:
  // lookup() scans it on a miss. The bucket is appended to index_pool; a
  // rebuilt bucket leaves its old range unused.
  const uint32_t bits = key_bits(k);
  const size_t h1 = hash(bits, MASK1), h2 = hash(bits, MASK2);
  const size_t visit[] = {h1, h2};
  index_bucket_t& b = index[k];
  b.begin = index_pool.size();
  b.sub = NO_SUB;
  for (size_t v = 0; v < 2; v++) {
    if (v == 1 && h2 == h1)
      continue;
    for (const auto& c : probe_list[visit[v]]) {
      if (!((bits ^ c.match) & c.mask & KEY_MASK))
        index_pool.push_back(c);
    }
  }
  b.end = index_pool.size();
  if (b.end - b.begin <= SUB_THRESHOLD)
    return;

  // Second level: bucket sort on funct7, keeping priority order within each
  // sub-bucket. An entry that does not fix all of funct7 goes in every
  // sub-bucket it can match.
  const auto for_each_sub = [](const index_entry_t& e, auto&& f) {
    const uint32_t fixed = e.match & SUB_MASK, free = ~e.mask & SUB_MASK;
    for (uint32_t x = free; ; x = (x - 1) & free) {  // every subset of free
      f(sub_key(fixed | x));
      if (!x)
        break;
    }
  };
  uint32_t start[SUB_SIZE + 1] = {0};
  size_t copies = 0;
  for (size_t i = b.begin; i < b.end; i++)
    for_each_sub(index_pool[i], [&](size_t s) { start[s + 1]++; copies++; });
  // Entries that leave funct7 free would be copied into most sub-buckets.
  if (copies > SUB_MAX_GROWTH * (b.end - b.begin))
    return;
  const size_t base = index_pool.size();
  for (size_t s = 0; s < SUB_SIZE; s++)
    start[s + 1] += start[s];
  b.sub = index_sub.size();
  for (size_t s = 0; s <= SUB_SIZE; s++)
    index_sub.push_back(base + start[s]);
  index_pool.resize(base + start[SUB_SIZE]);
  for (size_t i = b.begin; i < b.end; i++)
    for_each_sub(index_pool[i], [&](size_t s) { index_pool[base + start[s]++] = index_pool[i]; });
}

void disassembler_t::build_index()
{
  for (size_t i = 0; i < HASH_SIZE+1; i++)
    build_probe_list(i);
  index_pool.clear();
  index_pool.reserve(KEY_SIZE * 8);
  index_sub.clear();
  index.assign(KEY_SIZE, index_bucket_t());
  for (size_t k = 0; k < KEY_SIZE; k++)
    build_bucket(k);
  index_built_size = index_pool.size() + index_sub.size();
}

const disasm_insn_t* disassembler_t::lookup(insn_t insn) const
{
  const insn_bits_t bits = insn.bits();
  const index_bucket_t& b = index[key(bits)];
  uint32_t begin = b.begin, end = b.end;
  if (b.sub != NO_SUB) {
    begin = index_sub[b.sub + sub_key(bits)];
    end = index_sub[b.sub + sub_key(bits) + 1];
  }
  for (const index_entry_t *p = index_pool.data() + begin, *e = index_pool.data() + end; p != e; ++p)
    if ((bits & p->mask) == p->match)
      return p->insn;

  for (const auto& c : probe_list[HASH_SIZE])
    if ((bits & c.mask) == c.match)
      return c.insn;

  return NULL;
}

void NOINLINE disassembler_t::add_insn(disasm_insn_t* insn)
{
  size_t idx =
    (insn->get_mask() & MASK1) == MASK1 ? hash(insn->get_match(), MASK1) :
    (insn->get_mask() & MASK2) == MASK2 ? hash(insn->get_match(), MASK2) :
    HASH_SIZE;

  chain[idx].push_back(insn);

  // After construction, refresh the buckets whose probe includes this chain
  // (the catch-all chain is not indexed, so it only needs its probe list).
  if (!index.empty()) {
    build_probe_list(idx);
    if (idx == HASH_SIZE)
      return;
    for (size_t k = 0; k < KEY_SIZE; k++)
      if (hash(key_bits(k), MASK1) == idx || hash(key_bits(k), MASK2) == idx)
        build_bucket(k);
    // Rebuilt buckets leave their old ranges unused: compact once the index
    // has doubled since the last full build.
    if (index_pool.size() + index_sub.size() > 2 * index_built_size)
      build_index();
  }
}

disassembler_t::~disassembler_t()
{
  for (size_t i = 0; i < HASH_SIZE+1; i++)
    for (size_t j = 0; j < chain[i].size(); j++)
      delete chain[i][j];
}

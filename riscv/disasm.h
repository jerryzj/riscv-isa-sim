// See LICENSE for license details.

#ifndef _RISCV_DISASM_H
#define _RISCV_DISASM_H

#include "common.h"
#include "decode.h"
#include "isa_parser.h"
#include <string>
#include <sstream>
#include <algorithm>
#include <vector>

extern const char* xpr_name[NXPR];
extern const char* fpr_name[NFPR];
extern const char* vr_name[NVPR];
extern const char* csr_name(int which);
extern const char* frm_name(int which);

class arg_t
{
 public:
  virtual std::string to_string(insn_t val) const = 0;
  virtual ~arg_t() {}
};

class disasm_insn_t
{
 public:
  NOINLINE disasm_insn_t(const char* name_, uint32_t match, uint32_t mask,
                         std::vector<const arg_t*> args)
    : match(match), mask(mask), args(std::move(args))
  {
    name = name_;
    std::replace(name.begin(), name.end(), '_', '.');
  }

  bool operator == (insn_t insn) const
  {
    return (insn.bits() & mask) == match;
  }

  const char* get_name() const
  {
    return name.c_str();
  }

  std::string to_string(insn_t insn) const
  {
    std::string s;
    s.reserve(48);
    s += name;

    if (args.size())
    {
      bool next_arg_optional  = false;
      s.append(std::max(1, 8 - int(name.size())), ' ');
      for (size_t i = 0; i < args.size(); i++) {
        if (args[i] == nullptr) {
          next_arg_optional = true;
          continue;
        }
        std::string argString = args[i]->to_string(insn);
        if (next_arg_optional) {
          next_arg_optional = false;
          if (argString.empty()) continue;
        }
        if (i != 0) s += ", ";
        s += argString;
      }
    }
    return s;
  }

  uint32_t get_match() const { return match; }
  uint32_t get_mask() const { return mask; }

 private:
  uint32_t match;
  uint32_t mask;
  std::vector<const arg_t*> args;
  std::string name;
};

class disassembler_t
{
 public:
  disassembler_t(const isa_parser_t *isa, bool strict = false);
  ~disassembler_t();

  std::string disassemble(insn_t insn) const;
  // The first lookup() after construction or add_insn() builds the index,
  // so do not share one disassembler_t between threads without a lock.
  const disasm_insn_t* lookup(insn_t insn) const;

  void add_insn(disasm_insn_t* insn);

 private:
  static const int HASH_SIZE = 255;
  std::vector<const disasm_insn_t*> chain[HASH_SIZE+1];

  void add_instructions(const isa_parser_t* isa, bool strict);

  // Lookup index, in the spirit of binutils' riscv_hash[]: one bucket per
  // opcode[6:0] and bits [15:12] (funct3, and the RVC funct3), listing in
  // probe order the opcode and RVC chain entries that can match such an
  // instruction, without repeats of an earlier (match, mask). The catch-all
  // chain, probed last, is scanned on a miss. add_insn() empties the index,
  // and the next lookup() builds it again.
  struct index_entry_t {
    uint32_t mask;
    uint32_t match;
    const disasm_insn_t* insn;
  };
  static const size_t KEY_SIZE = 1 << 11;
  static size_t key(insn_bits_t insn) { return (insn & 0x7f) | ((insn >> 5) & 0x780); }
  mutable std::vector<std::vector<index_entry_t>> index;  // empty: not built
  void build_index() const;

  static const unsigned int MASK1 = 0x7f;
  static const unsigned int MASK2 = 0xe003;

  static unsigned int hash(insn_bits_t insn, unsigned int mask)
  {
    return (insn & mask) % HASH_SIZE;
  }
};

#endif

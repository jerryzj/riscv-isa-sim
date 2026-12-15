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

  // A reserved encoding: lookup() returns NULL for the instructions it
  // matches, rather than any lower-priority entry that also matches them.
  static disasm_insn_t* reserved(uint32_t match, uint32_t mask)
  {
    return new disasm_insn_t("", match, mask, {});
  }

  bool is_reserved() const { return name.empty(); }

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
  const disasm_insn_t* lookup(insn_t insn) const;

  void add_insn(disasm_insn_t* insn);

 private:
  static const int HASH_SIZE = 255;
  std::vector<const disasm_insn_t*> chain[HASH_SIZE+1];

  void add_instructions(const isa_parser_t* isa, bool strict);
  size_t chain_index(uint32_t match, uint32_t mask) const;
  void add_to_chain(disasm_insn_t* insn, size_t idx);
  // Reserve the encodings (match, mask) of an instruction with the given
  // opcode mask: its chain gets an entry that stops lookup() there, ahead
  // of that instruction, so other chains keep their priority.
  void add_reserved(uint32_t match, uint32_t mask, uint32_t insn_mask);

  // Lookup index, in the spirit of binutils' riscv_hash[]. Instructions are
  // bucketed by opcode[6:0] and bits [15:12] (funct3, and the RVC funct3).
  // Each bucket lists, in priority order, the opcode and RVC chain entries
  // that probing the hash chains would visit for an instruction with that key,
  // minus entries that can never match first; the catch-all chain, probed
  // last, is scanned on a miss. Buckets that are still long get a second
  // level keyed by funct7 (bits [31:25]), unless that would copy most entries
  // into most sub-buckets. lookup() returns the same result as
  // probing the chains, but scans a few entries instead of hundreds.
  struct index_entry_t {
    uint32_t mask;
    uint32_t match;
    const disasm_insn_t* insn;
  };
  struct index_bucket_t {
    uint32_t begin, end;  // range in index_pool
    uint32_t sub;         // NO_SUB, or first of SUB_SIZE+1 offsets in index_sub
  };
  static const uint32_t KEY_MASK = 0xf07f;
  static const size_t KEY_SIZE = 1 << 11;
  static const uint32_t SUB_MASK = 0xfe000000;
  static const size_t SUB_SIZE = 1 << 7;
  static const size_t SUB_THRESHOLD = 8;
  static const size_t SUB_MAX_GROWTH = 4;
  static const uint32_t NO_SUB = UINT32_MAX;
  static size_t key(insn_bits_t insn) { return (insn & 0x7f) | ((insn >> 5) & 0x780); }
  static uint32_t key_bits(size_t key) { return (key & 0x7f) | ((key & 0x780) << 5); }
  static size_t sub_key(insn_bits_t insn) { return (insn >> 25) & 0x7f; }

  std::vector<index_entry_t> probe_list[HASH_SIZE+1];
  std::vector<index_entry_t> index_pool;
  std::vector<uint32_t> index_sub;
  std::vector<index_bucket_t> index;
  void build_probe_list(size_t idx);
  void build_bucket(size_t key);
  void build_index();
  size_t index_built_size = 0;  // index_pool + index_sub size after build_index()

  static const unsigned int MASK1 = 0x7f;
  static const unsigned int MASK2 = 0xe003;

  static unsigned int hash(insn_bits_t insn, unsigned int mask)
  {
    return (insn & mask) % HASH_SIZE;
  }
};

#endif

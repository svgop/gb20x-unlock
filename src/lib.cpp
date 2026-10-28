#include "lib.h"

#include <cstdio>
#include <cstring>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace util {

std::vector<uint8_t> ReadFile(const std::string& path, std::string& err) {
  std::FILE* f = std::fopen(path.c_str(), "rb");
  if (!f) { err = "cannot open " + path; return {}; }
  std::fseek(f, 0, SEEK_END);
  long n = std::ftell(f);
  std::fseek(f, 0, SEEK_SET);
  if (n < 0) { std::fclose(f); err = "cannot size " + path; return {}; }
  std::vector<uint8_t> buf(static_cast<size_t>(n));
  if (n > 0 && std::fread(buf.data(), 1, buf.size(), f) != buf.size()) {
    std::fclose(f); err = "short read " + path; return {};
  }
  std::fclose(f);
  return buf;
}

bool WriteFileAtomic(const std::string& path, const std::vector<uint8_t>& data,
                     std::string& err) {
  std::string tmp = path + ".tmp-patch";
  std::FILE* f = std::fopen(tmp.c_str(), "wb");
  if (!f) { err = "cannot create " + tmp; return false; }
  if (!data.empty() && std::fwrite(data.data(), 1, data.size(), f) != data.size()) {
    std::fclose(f); err = "short write " + tmp; return false;
  }
  std::fclose(f);
  if (std::rename(tmp.c_str(), path.c_str()) != 0) {
    err = "rename failed " + tmp + " -> " + path;
    return false;
  }
  return true;
}

bool CopyFile(const std::string& from, const std::string& to, std::string& err) {
  std::vector<uint8_t> d = ReadFile(from, err);
  if (!err.empty()) return false;
  return WriteFileAtomic(to, d, err);
}

bool FileExists(const std::string& path) {
  std::FILE* f = std::fopen(path.c_str(), "rb");
  if (!f) return false;
  std::fclose(f);
  return true;
}

std::string Hex(const uint8_t* p, size_t n) {
  static const char* k = "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; i++) {
    s.push_back(k[p[i] >> 4]);
    s.push_back(k[p[i] & 0xF]);
  }
  return s;
}

// ---- compact SHA-256 (FIPS 180-4) ----
namespace {
struct Sha256 {
  uint32_t h[8];
  uint64_t len = 0;
  uint8_t buf[64];
  size_t bufn = 0;
  Sha256() {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372,
                                   0xa54ff53a, 0x510e527f, 0x9b05688c,
                                   0x1f83d9ab, 0x5be0cd19};
    std::memcpy(h, iv, sizeof h);
  }
  static uint32_t Ror(uint32_t x, int r) { return (x >> r) | (x << (32 - r)); }
  void Block(const uint8_t* p) {
    static const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
      w[i] = (uint32_t(p[i * 4]) << 24) | (uint32_t(p[i * 4 + 1]) << 16) |
             (uint32_t(p[i * 4 + 2]) << 8) | uint32_t(p[i * 4 + 3]);
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = Ror(w[i - 15], 7) ^ Ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = Ror(w[i - 2], 17) ^ Ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f2 = h[5],
             g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = Ror(e, 6) ^ Ror(e, 11) ^ Ror(e, 25);
      uint32_t ch = (e & f2) ^ (~e & g);
      uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = Ror(a, 2) ^ Ror(a, 13) ^ Ror(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh = g; g = f2; f2 = e; e = d + t1;
      d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f2; h[6] += g; h[7] += hh;
  }
  void Update(const uint8_t* p, size_t n) {
    len += n;
    while (n) {
      size_t take = 64 - bufn;
      if (take > n) take = n;
      std::memcpy(buf + bufn, p, take);
      bufn += take; p += take; n -= take;
      if (bufn == 64) { Block(buf); bufn = 0; }
    }
  }
  void Final(uint8_t out[32]) {
    uint64_t bits = len * 8;
    uint8_t pad = 0x80;
    Update(&pad, 1);
    uint8_t z = 0;
    while (bufn != 56) Update(&z, 1);
    uint8_t lb[8];
    for (int i = 0; i < 8; i++) lb[i] = uint8_t(bits >> (56 - i * 8));
    Update(lb, 8);
    for (int i = 0; i < 8; i++) {
      out[i * 4] = uint8_t(h[i] >> 24);
      out[i * 4 + 1] = uint8_t(h[i] >> 16);
      out[i * 4 + 2] = uint8_t(h[i] >> 8);
      out[i * 4 + 3] = uint8_t(h[i]);
    }
  }
};
}  // namespace

std::string Sha256Hex(const uint8_t* p, size_t n) {
  Sha256 s;
  s.Update(p, n);
  uint8_t d[32];
  s.Final(d);
  return Hex(d, 32);
}

}  // namespace util

namespace nvuc {

static uint32_t Rd32(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) |
         (uint32_t(p[3]) << 24);
}

int LocateBooter(const std::vector<uint8_t>& file, Located& out, std::string& err) {
  if (file.size() < cal::SLOT_ARRAY_OFF + cal::SLOT_STRIDE) {
    err = "file too small to be a NVUCODES container";
    return 2;
  }
  if (std::memcmp(file.data(), cal::NVUC_MAGIC, sizeof cal::NVUC_MAGIC) != 0) {
    err = "container magic mismatch (expected NVUCODES)";
    return 2;
  }
  const size_t nSlots = (file.size() - cal::SLOT_ARRAY_OFF) / cal::SLOT_STRIDE;
  const size_t limit = nSlots < cal::SLOT_COUNT ? nSlots : cal::SLOT_COUNT;
  for (size_t i = 0; i < limit; i++) {
    const uint8_t* rec = file.data() + cal::SLOT_ARRAY_OFF + i * cal::SLOT_STRIDE;
    uint32_t size = Rd32(rec);
    uint32_t tag = Rd32(rec + 16);
    uint32_t off = Rd32(rec + 4 * 5);  // {size,r1,r2,r3,tag,offset}: last u32
    if (size != cal::BOOTER_SIZE || tag != cal::RECORD_TAG) continue;
    if (uint64_t(off) + size > file.size()) continue;
    const uint8_t* blobp = file.data() + off;
    if (std::memcmp(blobp + cal::BOOTER_SIG_OFF, cal::BOOTER_SIG,
                    sizeof cal::BOOTER_SIG) != 0)
      continue;
    out.slotIndex = uint32_t(i);
    out.fileOff = off;
    out.size = size;
    return 0;
  }
  err = "plaintext loader blob not found (record fields/signature mismatch)";
  return 2;
}

}  // namespace nvuc

namespace blobr {

static uint32_t Rd32(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) |
         (uint32_t(p[3]) << 24);
}

int Parse(const std::vector<uint8_t>& blob, Model& m, std::string& err) {
  if (blob.size() < cal::BOOTER_SIZE) { err = "blob short"; return 2; }
  m = Model{};
  m.tableOff = cal::TABLE_OFF;
  m.freeEnd = cal::FREE_SPAN_END;
  for (uint32_t i = 0; i < cal::BRANCH_COUNT; i++) {
    const cal::Branch& br = cal::BRANCHES[i];
    if (uint64_t(br.off) + br.len > blob.size()) { err = "branch site OOB"; return 2; }
    const uint8_t* p = blob.data() + br.off;
    bool isOrig = std::memcmp(p, br.orig, br.len) == 0;
    const uint8_t* nop = br.len == 2 ? cal::NOP2 : cal::NOP4;
    bool isNop = std::memcmp(p, nop, br.len) == 0;
    if (isNop) {
      m.flippedMask |= (1u << i);
    } else if (!isOrig) {
      char buf[160];
      std::snprintf(buf, sizeof buf,
                    "calibration drift at enforcement branch %s (blob +0x%X): "
                    "bytes are neither original nor NOP",
                    br.name, br.off);
      err = buf;
      return 2;
    }
  }
  m.alreadyPatched = m.flippedMask == ((1u << cal::BRANCH_COUNT) - 1u);

  // count site
  uint32_t count = 0;
  if (cal::COUNT_LOC_KIND == 0) {
    count = blob[cal::COUNT_LOC_OFF];
  } else if (cal::COUNT_LOC_KIND == 1) {
    // code immediate: decoded count kept in the orig immediate; patched count
    // is written back with the same instruction encoding by Build(). For
    // parsing, re-decode the immediate as a signed 12-bit addi/li payload.
    const uint8_t* p = blob.data() + cal::COUNT_LOC_OFF;
    uint32_t insn = Rd32(p);
    int32_t imm = int32_t(insn) >> 20;  // assumes I-type li/addi form
    count = uint32_t(imm);
  } else {
    err = "count location unresolved in calibration";
    return 2;
  }
  m.tableCount = count;
  m.entries.clear();
  for (uint32_t i = 0; i < count; i++) {
    uint64_t eo = uint64_t(m.tableOff) + uint64_t(i) * 16;
    if (eo + 16 > blob.size()) { err = "table overrun while parsing"; return 2; }
    const uint8_t* p = blob.data() + eo;
    Entry e;
    e.addr = Rd32(p); e.pad = Rd32(p + 4); e.mask = Rd32(p + 8); e.orv = Rd32(p + 12);
    m.entries.push_back(e);
  }
  return 0;
}

void Describe(const Model& m) {
  std::printf("  enforcement branches: %u/%u NOP'd (patched=%s)\n",
              __builtin_popcount(m.flippedMask), cal::BRANCH_COUNT,
              m.alreadyPatched ? "YES" : "no");
  std::printf("  writer table @ blob+0x%X: %u entries, free span ends 0x%X\n",
              m.tableOff, m.tableCount, m.freeEnd);
  for (uint32_t i = 0; i < m.tableCount; i++) {
    const Entry& e = m.entries[i];
    std::printf("    [%2u] addr %08X pad %08X mask %08X or %08X\n", i, e.addr,
                e.pad, e.mask, e.orv);
  }
}

}  // namespace blobr

namespace patch {

static void Wr32(uint8_t* p, uint32_t v) {
  p[0] = uint8_t(v); p[1] = uint8_t(v >> 8);
  p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24);
}

int Build(const std::vector<uint8_t>& orig, std::vector<uint8_t>& inOut,
          const nvuc::Located& loc, const Plan& plan, Result& res,
          std::string& err) {
  if (orig.size() != inOut.size()) { err = "size mismatch"; return 2; }
  uint8_t* blob = inOut.data() + loc.fileOff;

  // 1) NOP every enforcement branch that is not already NOP'd.
  for (uint32_t i = 0; i < cal::BRANCH_COUNT; i++) {
    const cal::Branch& br = cal::BRANCHES[i];
    const uint8_t* p = blob + br.off;
    const uint8_t* nop = br.len == 2 ? cal::NOP2 : cal::NOP4;
    if (std::memcmp(p, nop, br.len) == 0) continue;  // already flipped
    if (std::memcmp(p, br.orig, br.len) != 0) {
      err = "calibration drift (branch site) — refusing to patch";
      return 2;
    }
    std::memcpy(blob + br.off, nop, br.len);
    res.edits.push_back({loc.fileOff + br.off, br.len, br.name});
  }

  // 2) entries
  blobr::Model m;
  int rc = blobr::Parse(std::vector<uint8_t>(blob, blob + cal::BOOTER_SIZE), m, err);
  if (rc != 0) return 2;  // re-parse after flips (count site still original)

  if (plan.replaceMode) {
    if (plan.slots.size() != plan.entries.size()) {
      err = "replace mode: slots[] and entries[] must have equal length";
      return 5;
    }
    for (size_t i = 0; i < plan.entries.size(); i++) {
      uint32_t s = plan.slots[i];
      if (s >= m.tableCount) { err = "slot index beyond current table"; return 5; }
      uint64_t eo = uint64_t(m.tableOff) + uint64_t(s) * 16;
      uint8_t* dst = blob + eo;
      const blobr::Entry& e = plan.entries[i];
      Wr32(dst + 0, e.addr); Wr32(dst + 4, e.pad);
      Wr32(dst + 8, e.mask); Wr32(dst + 12, e.orv);
      res.edits.push_back({loc.fileOff + eo, 16, "replaced slot"});
    }
    res.newCount = m.tableCount;
    res.tableEndAfter = uint64_t(m.tableOff) + uint64_t(m.tableCount) * 16;
    return 0;
  }

  // append mode
  uint32_t newCount = m.tableCount + uint32_t(plan.entries.size());
  uint64_t appendAt = uint64_t(m.tableOff) + uint64_t(m.tableCount) * 16;
  uint64_t endAfter = appendAt + uint64_t(plan.entries.size()) * 16;
  if (endAfter > m.freeEnd) { err = "append exceeds free span"; return 5; }

  if (cal::COUNT_LOC_KIND == 0) {
    // NOTE: the count-cap enforcement branch (bltu, count>0x20) is part of
    // BRANCHES and gets NOP'd above, so the pristine COUNT_HARD_CAP no longer
    // binds at runtime; the free-span bound below is the real limit.
    if (blob[cal::COUNT_LOC_OFF] != m.tableCount) {
      err = "calibration drift (count byte value)";
      return 2;
    }
    blob[cal::COUNT_LOC_OFF] = uint8_t(newCount);
    res.edits.push_back({loc.fileOff + cal::COUNT_LOC_OFF, 1, "count byte"});
  } else if (cal::COUNT_LOC_KIND == 1) {
    err = "count-as-immediate patching not supported; regenerate calibration";
    return 5;
  } else {
    // kind 2: runtime count is staged upstream. The count-cap enforcement
    // branch is NOP'd (part of BRANCHES), so the executor imposes no cap;
    // whether appended entries RUN depends on the staged count value — the
    // named staging residual. Append anyway; flag it.
    res.countUnresolved = true;
  }

  uint8_t* dst = blob + appendAt;
  for (size_t i = 0; i < plan.entries.size(); i++) {
    const blobr::Entry& e = plan.entries[i];
    Wr32(dst + 0, e.addr); Wr32(dst + 4, e.pad);
    Wr32(dst + 8, e.mask); Wr32(dst + 12, e.orv);
    dst += 16;
  }
  res.edits.push_back({loc.fileOff + appendAt,
                       uint32_t(plan.entries.size() * 16), "appended entries"});
  res.newCount = newCount;
  res.tableEndAfter = endAfter;
  return 0;
}

int VerifyDiff(const std::vector<uint8_t>& orig, const std::vector<uint8_t>& inOut,
               const nvuc::Located& loc, const Plan& plan, const Result& res,
               std::string& err) {
  if (orig.size() != inOut.size()) { err = "size mismatch in verify"; return 2; }
  // container header must be untouched
  if (std::memcmp(orig.data(), inOut.data(), 0x18) != 0) {
    err = "container header changed";
    return 2;
  }
  size_t changed = 0;
  for (size_t i = 0; i < orig.size(); i++) {
    if (orig[i] == inOut[i]) continue;
    changed++;
    uint64_t off = i;
    bool allowed = false;
    for (const EditRange& r : res.edits) {
      if (off >= r.off && off < r.off + r.len) { allowed = true; break; }
    }
    if (!allowed) {
      err = "unexpected byte change at file offset 0x";
      char buf[32];
      std::snprintf(buf, sizeof buf, "%llX", (unsigned long long)off);
      err += buf;
      return 2;
    }
  }
  if (changed == 0 && !res.edits.empty()) {
    err = "no changes present despite patch plan";
    return 2;
  }
  // intended bytes present: branches NOP'd, count updated, entries match
  const uint8_t* blob = inOut.data() + loc.fileOff;
  for (uint32_t i = 0; i < cal::BRANCH_COUNT; i++) {
    const cal::Branch& br = cal::BRANCHES[i];
    const uint8_t* nop = br.len == 2 ? cal::NOP2 : cal::NOP4;
    if (std::memcmp(blob + br.off, nop, br.len) != 0) {
      err = "branch not NOP'd after patch"; return 2;
    }
  }
  if (cal::COUNT_LOC_KIND == 0 && blob[cal::COUNT_LOC_OFF] != res.newCount) {
    err = "count byte not updated"; return 2;
  }
  // intended entries present at their final locations
  blobr::Model pm;
  {
    std::vector<uint8_t> pb(blob, blob + cal::BOOTER_SIZE);
    std::string perr;
    if (blobr::Parse(pb, pm, perr) != 0) { err = "re-parse failed: " + perr; return 2; }
  }
  if (pm.tableCount < plan.entries.size()) {
    err = "entry count did not grow to cover the plan"; return 2;
  }
  // verify each planned entry exists somewhere in the parsed table
  for (const blobr::Entry& e : plan.entries) {
    bool found = false;
    for (const blobr::Entry& x : pm.entries) {
      if (x.addr == e.addr && x.pad == e.pad && x.mask == e.mask && x.orv == e.orv) {
        found = true; break;
      }
    }
    if (!found) {
      char buf[96];
      std::snprintf(buf, sizeof buf, "planned entry %08X not present after patch", e.addr);
      err = buf;
      return 2;
    }
  }
  if (res.countUnresolved) {
    std::printf("note: count site is runtime-staged (kind 2) — appended entries "
                "execute only if the upstream staging counts the table span "
                "(named residual; see SPEC Form D gates)\n");
  }
  std::printf("verify: %zu byte(s) changed, all inside intended regions\n", changed);
  return 0;
}

}  // namespace patch

#pragma once
#include "calib.h"
#include <cstdint>
#include <string>
#include <vector>

namespace util {
std::vector<uint8_t> ReadFile(const std::string& path, std::string& err);
bool WriteFileAtomic(const std::string& path, const std::vector<uint8_t>& data,
                     std::string& err);
bool CopyFile(const std::string& from, const std::string& to, std::string& err);
bool FileExists(const std::string& path);
std::string Sha256Hex(const uint8_t* p, size_t n);
std::string Hex(const uint8_t* p, size_t n);
}  // namespace util

namespace nvuc {
// Verify container magic and locate the plaintext loader blob by record
// fields + calibration signature. err set on failure. Returns 0 on success,
// 2 on calibration mismatch (unexpected bytes), 3 on I/O (already handled by
// caller reading the file), 1 on not-found.
int LocateBooter(const std::vector<uint8_t>& file, Located& out, std::string& err);
}  // namespace nvuc

namespace blobr {
// Parse the loader blob (bytes at fileOff..+BOOTER_SIZE extracted by caller).
// Verifies every enforcement branch against orig (or NOP = already flipped);
// anything else is calibration drift -> exit 2 semantics (return 2).
int Parse(const std::vector<uint8_t>& blob, Model& m, std::string& err);
void Describe(const Model& m);
}  // namespace blobr

namespace patch {
struct Plan {
  // append mode: entries appended after the current table (requires the count
  // site to be writable; with COUNT_LOC_KIND==2 the runtime count is staged
  // upstream and appended entries may be inert — flagged, not fatal).
  // replace mode: entries overwrite the (existing) table slots listed in
  // `slots` (same length as `entries`); no count edit; staging-independent.
  bool replaceMode = false;
  std::vector<uint32_t> slots;      // replace mode: slot index per entry
  std::vector<blobr::Entry> entries;
};
struct EditRange {
  uint64_t off;  // absolute file offset
  uint32_t len;
  const char* what;
};
struct Result {
  std::vector<EditRange> edits;   // regions intentionally changed
  uint32_t newCount = 0;
  uint64_t tableEndAfter = 0;
  bool countUnresolved = false;   // kind 2: runtime count not edited here
};

// Patch in memory. orig must be the pristine file bytes (same size) for the
// allowed-region verification. Returns 0 ok, 2 drift, 5 plan error (capacity).
int Build(const std::vector<uint8_t>& orig, std::vector<uint8_t>& inOut,
          const nvuc::Located& loc, const Plan& plan, Result& res,
          std::string& err);

// Verify inOut against orig: every differing byte must lie inside res.edits,
// and the intended bytes must be present. Returns 0 ok, else 2 with err.
int VerifyDiff(const std::vector<uint8_t>& orig, const std::vector<uint8_t>& inOut,
               const nvuc::Located& loc, const Plan& plan, const Result& res,
               std::string& err);
}  // namespace patch

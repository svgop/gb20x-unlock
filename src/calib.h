#pragma once
// Shared types over the generated calibration header.
#include "calib_gen.h"
#include <cstdint>
#include <string>
#include <vector>

namespace blobr {
struct Entry {
  uint32_t addr = 0, pad = 0, mask = 0, orv = 0;
};
struct Model {
  bool alreadyPatched = false;   // all enforcement branches already NOP'd
  uint32_t flippedMask = 0;      // bit i set = BRANCHES[i] already NOP
  uint32_t tableOff = 0;
  uint32_t tableCount = 0;       // current entry count (from count site)
  uint32_t freeEnd = 0;          // blob offset where the free span ends
  std::vector<Entry> entries;    // current table contents
};
}  // namespace blobr

namespace nvuc {
struct Located {
  uint32_t slotIndex = 0;
  uint64_t fileOff = 0;          // absolute offset of the loader blob in file
  uint32_t size = 0;
};
}  // namespace nvuc

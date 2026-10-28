// gb20x-unlock — offline ucodes-container patcher (research build).
// Subcommands: inspect | dryrun | patch | verify | restore.
#include "lib.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

int Usage() {
  std::printf(
      "gb20x-unlock (research build; never executed on GPU by this tool)\n"
      "  inspect  FILE                       parse + show loader state\n"
      "  dryrun   FILE [opts]                patch in memory, verify, report\n"
      "  patch    FILE [opts] --yes          backup + patch the file\n"
      "  verify   FILE                       check patched state\n"
      "  restore  FILE                       revert from FILE.bak\n"
      "opts: --ss0 0x88888888 --ss1 0x8 --en 0x1 --tiles N --emit PATH\n"
      "      --replace --slots 28,29,30   (replace existing table slots —\n"
      "                                    staging-independent; overwrites boot\n"
      "                                    writes: inspect first, choose slots)\n");
  return 4;
}

uint32_t ParseU32(const char* s, bool& ok) {
  ok = true;
  char* end = nullptr;
  unsigned long long v = std::strtoull(s, &end, 0);
  if (!end || *end != '\0' || v > 0xFFFFFFFFull) ok = false;
  return uint32_t(v);
}

struct Opts {
  uint32_t ss0 = 0x88888888, ss1 = 0x8, en = 0x1;
  uint32_t tiles = 0;
  bool emit = false;
  std::string emitPath;
  bool yes = false;
  bool replace = false;
  std::vector<uint32_t> slots;  // replace mode: table slot per entry
};

patch::Plan MakePlan(const Opts& o) {
  patch::Plan p;
  p.replaceMode = o.replace;
  p.slots = o.slots;
  blobr::Entry e0; e0.addr = 0x8283E0; e0.mask = 0x00000000; e0.orv = o.ss0;
  blobr::Entry e1; e1.addr = 0x8283E4; e1.mask = 0x00000000; e1.orv = o.ss1;
  blobr::Entry e2; e2.addr = 0x8283E8; e2.mask = 0x00000000; e2.orv = o.en;
  p.entries.push_back(e0);
  p.entries.push_back(e1);
  p.entries.push_back(e2);
  for (uint32_t i = 0; i < o.tiles; i++) {
    uint32_t base = 0x8483E0 + (i << 14);
    blobr::Entry t0; t0.addr = base;     t0.mask = 0; t0.orv = o.ss0;
    blobr::Entry t1; t1.addr = base + 4; t1.mask = 0; t1.orv = o.ss1;
    p.entries.push_back(t0);
    p.entries.push_back(t1);
  }
  return p;
}

int LoadAndLocate(const std::string& path, std::vector<uint8_t>& file,
                  nvuc::Located& loc) {
  std::string err;
  file = util::ReadFile(path, err);
  if (!err.empty()) { std::fprintf(stderr, "error: %s\n", err.c_str()); return 3; }
  int rc = nvuc::LocateBooter(file, loc, err);
  if (rc != 0) {
    std::fprintf(stderr, "error: %s\n"
                 "This usually means the driver version differs from the "
                 "calibration corpus. Regenerate calib_gen.h after "
                 "re-validating offsets.\n", err.c_str());
    return 2;
  }
  std::printf("container: %s\n  sha256=%s\n  loader blob: slot %u, file off "
              "0x%llX, %u bytes\n",
              path.c_str(), util::Sha256Hex(file.data(), file.size()).c_str(),
              loc.slotIndex, (unsigned long long)loc.fileOff, loc.size);
  return 0;
}

int CmdInspect(const std::string& path) {
  std::vector<uint8_t> file;
  nvuc::Located loc;
  int rc = LoadAndLocate(path, file, loc);
  if (rc != 0) return rc;
  blobr::Model m;
  std::string err;
  std::vector<uint8_t> blob(file.begin() + loc.fileOff,
                            file.begin() + loc.fileOff + loc.size);
  rc = blobr::Parse(blob, m, err);
  if (rc != 0) { std::fprintf(stderr, "error: %s\n", err.c_str()); return rc; }
  blobr::Describe(m);
  return 0;
}

int CmdDryRun(const std::string& path, const Opts& o) {
  std::vector<uint8_t> file;
  nvuc::Located loc;
  int rc = LoadAndLocate(path, file, loc);
  if (rc != 0) return rc;

  blobr::Model m;
  std::string err;
  std::vector<uint8_t> blobOrig(file.begin() + loc.fileOff,
                                file.begin() + loc.fileOff + loc.size);
  rc = blobr::Parse(blobOrig, m, err);
  if (rc != 0) { std::fprintf(stderr, "error: %s\n", err.c_str()); return rc; }
  blobr::Describe(m);

  patch::Plan plan = MakePlan(o);
  patch::Result res;
  std::vector<uint8_t> patched = file;
  rc = patch::Build(file, patched, loc, plan, res, err);
  if (rc != 0) { std::fprintf(stderr, "patch build failed: %s\n", err.c_str()); return rc; }
  std::printf("plan: %s mode, %zu new entr%s (SS0=%08X SS1=%08X EN=%X tiles=%u)"
              "%s\n",
              plan.replaceMode ? "REPLACE" : "APPEND",
              plan.entries.size(), plan.entries.size() == 1 ? "y" : "ies",
              o.ss0, o.ss1, o.en, o.tiles,
              res.countUnresolved ? "  [count site runtime-staged — appended "
                                   "entries may be inert pending staging "
                                   "residual]" : "");
  if (plan.replaceMode) {
    std::printf("  replacing slots (boot writes lost — verify with inspect):");
    for (uint32_t s : o.slots) std::printf(" %u", s);
    std::printf("\n");
  }
  for (const patch::EditRange& e : res.edits)
    std::printf("  edit: file off 0x%llX len %u (%s)\n",
                (unsigned long long)e.off, e.len, e.what);

  rc = patch::VerifyDiff(file, patched, loc, plan, res, err);
  if (rc != 0) { std::fprintf(stderr, "verify failed: %s\n", err.c_str()); return rc; }
  std::printf("dryrun OK: patched sha256=%s\n",
              util::Sha256Hex(patched.data(), patched.size()).c_str());
  if (o.emit) {
    err.clear();
    if (!util::WriteFileAtomic(o.emitPath, patched, err)) {
      std::fprintf(stderr, "emit failed: %s\n", err.c_str());
      return 3;
    }
    std::printf("patched copy written: %s\n", o.emitPath.c_str());
  }
  return 0;
}

int CmdPatch(const std::string& path, const Opts& o) {
  if (!o.yes) {
    std::fprintf(stderr,
                 "refusing to patch without --yes.\n"
                 "Run a dryrun first. Failure mode on unsupported state is a "
                 "boot-kill (hard reset), not a silent skip.\n");
    return 4;
  }
  std::vector<uint8_t> file;
  nvuc::Located loc;
  int rc = LoadAndLocate(path, file, loc);
  if (rc != 0) return rc;
  blobr::Model m;
  std::string err;
  std::vector<uint8_t> blob(file.begin() + loc.fileOff,
                            file.begin() + loc.fileOff + loc.size);
  rc = blobr::Parse(blob, m, err);
  if (rc != 0) { std::fprintf(stderr, "error: %s\n", err.c_str()); return rc; }
  if (m.alreadyPatched) {
    std::printf("already patched (all branches NOP'd) — nothing to do\n");
    return 0;
  }
  patch::Plan plan = MakePlan(o);
  patch::Result res;
  std::vector<uint8_t> patched = file;
  rc = patch::Build(file, patched, loc, plan, res, err);
  if (rc != 0) { std::fprintf(stderr, "patch build failed: %s\n", err.c_str()); return rc; }
  rc = patch::VerifyDiff(file, patched, loc, plan, res, err);
  if (rc != 0) { std::fprintf(stderr, "verify failed: %s\n", err.c_str()); return rc; }

  const std::string bak = path + ".bak";
  err.clear();
  if (!util::CopyFile(path, bak, err)) {
    std::fprintf(stderr, "backup failed: %s\n", err.c_str());
    return 3;
  }
  err.clear();
  if (!util::WriteFileAtomic(path, patched, err)) {
    std::fprintf(stderr, "write failed: %s (original intact; backup at %s)\n",
                 err.c_str(), bak.c_str());
    return 3;
  }
  std::printf("patched %s (backup: %s)\n", path.c_str(), bak.c_str());
  return 0;
}

int CmdVerify(const std::string& path) {
  std::vector<uint8_t> file;
  nvuc::Located loc;
  int rc = LoadAndLocate(path, file, loc);
  if (rc != 0) return rc;
  blobr::Model m;
  std::string err;
  std::vector<uint8_t> blob(file.begin() + loc.fileOff,
                            file.begin() + loc.fileOff + loc.size);
  rc = blobr::Parse(blob, m, err);
  if (rc != 0) { std::fprintf(stderr, "error: %s\n", err.c_str()); return rc; }
  blobr::Describe(m);
  bool anyUnlockEntry = false;
  for (const blobr::Entry& e : m.entries) {
    if (e.addr == 0x8283E0 || e.addr == 0x8283E4 || e.addr == 0x8283E8 ||
        ((e.addr & 0xFFFF) == 0x83E0 || (e.addr & 0xFFFF) == 0x83E4)) {
      anyUnlockEntry = true;
      std::printf("  unlock entry: addr %08X mask %08X or %08X\n", e.addr,
                  e.mask, e.orv);
    }
  }
  std::printf("state: %s\n",
              (m.alreadyPatched && anyUnlockEntry) ? "PATCHED"
                                                   : (m.alreadyPatched
                                                          ? "branches flipped, "
                                                            "no unlock entries"
                                                          : "NOT patched"));
  return (m.alreadyPatched && anyUnlockEntry) ? 0 : 2;
}

int CmdRestore(const std::string& path) {
  const std::string bak = path + ".bak";
  if (!util::FileExists(bak)) {
    std::fprintf(stderr, "no backup at %s\n", bak.c_str());
    return 3;
  }
  std::string err;
  if (!util::CopyFile(bak, path, err)) {
    std::fprintf(stderr, "restore failed: %s\n", err.c_str());
    return 3;
  }
  std::printf("restored %s from %s\n", path.c_str(), bak.c_str());
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 3) return Usage();
  const std::string cmd = argv[1];
  const std::string path = argv[2];
  Opts o;
  for (int i = 3; i < argc; i++) {
    const std::string a = argv[i];
    bool ok = true;
    if (a == "--yes") o.yes = true;
    else if (a == "--replace") o.replace = true;
    else if (a == "--slots" && i + 1 < argc) {
      // comma-separated slot indices, e.g. --slots 28,29,30
      const std::string list = argv[++i];
      size_t pos = 0;
      while (pos < list.size()) {
        size_t comma = list.find(',', pos);
        if (comma == std::string::npos) comma = list.size();
        if (comma > pos) {
          char* end = nullptr;
          unsigned long v = std::strtoul(list.substr(pos, comma - pos).c_str(), &end, 0);
          if (!end || *end != '\0' || v > 254) { ok = false; break; }
          o.slots.push_back(uint32_t(v));
        }
        pos = comma + 1;
      }
    }
    else if (a == "--emit" && i + 1 < argc) { o.emit = true; o.emitPath = argv[++i]; }
    else if (a == "--ss0" && i + 1 < argc) o.ss0 = ParseU32(argv[++i], ok);
    else if (a == "--ss1" && i + 1 < argc) o.ss1 = ParseU32(argv[++i], ok);
    else if (a == "--en"  && i + 1 < argc) o.en  = ParseU32(argv[++i], ok);
    else if (a == "--tiles" && i + 1 < argc) o.tiles = ParseU32(argv[++i], ok);
    else { std::fprintf(stderr, "unknown/incomplete option: %s\n", a.c_str()); return Usage(); }
    if (!ok) { std::fprintf(stderr, "bad numeric value near %s\n", a.c_str()); return Usage(); }
  }
  if (cmd == "inspect") return CmdInspect(path);
  if (cmd == "dryrun")  return CmdDryRun(path, o);
  if (cmd == "patch")   return CmdPatch(path, o);
  if (cmd == "verify")  return CmdVerify(path);
  if (cmd == "restore") return CmdRestore(path);
  return Usage();
}

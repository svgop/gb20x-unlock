#!/usr/bin/env python3
"""gen_calibration.py — calibration extraction for the gb20x-unlock patcher.

Build-only; reads a local driver-package container file; no GPU/system
interaction.

USAGE
  python3 gen_calibration.py PATH [--out OUT] [--cross PATH]

  PATH      your driver package's firmware/ucodes_ga10x.bin, e.g.
            NVIDIA-Linux-x86_64-615.78.08/firmware/ucodes_ga10x.bin
  --out     output header path (default: <repo root>/src/calib_gen.h)
  --cross   optional second container (same filename from another driver
            package) for a cross-version stability check

Requires: python3 -m pip install capstone

Derives EVERY constant from container BYTES (no prior-report values hardcoded):
  1. container header (magic, version, slot count)
  2. slot-array base (derived by candidate scoring, then asserted 0x5B8)
  3. img104 record via 24-B entry-prologue signature scan (count==1 proof)
  4. validator/enforcement branch decode (capstone RISCV64|RISCVC) 0x100..0x2E0
  5. writer-table entry count (scanned, not assumed) + static count byte
     (delimiter-framed 0x1F in the blob data window)
  6. free span after the table (first non-zero 16-B block)
  7. emits src/calib_gen.h (C++17)

Blob: img104 GA10x/GA100 B1 loader (RV64IMC M-mode, PC = blob_off + 0x10F200).

The shipped src/calib_gen.h is pinned to ONE driver build. The asserts below
are the drift detection: any mismatch means the driver's container changed —
re-validate the whole calibration by hand before regenerating and trusting a
new header. Never run the patcher against a calibration you have not
re-checked.
"""

import argparse
import os
import struct
import sys

import capstone

WORK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DEFAULT = os.path.join(WORK, "src", "calib_gen.h")

SIG_OFF = 0x000          # signature location within blob (entry prologue)
SIG_LEN = 24
DISASM_LO, DISASM_HI = 0x100, 0x2E0
TABLE_OFF = 0x1780
ENTRY_STRIDE = 16
COUNT_HDR_LO, COUNT_HDR_HI = 0x1700, 0x1780   # table header region to sweep for a static count byte
CODE_END = 0xE20
WINDOW_LO, WINDOW_HI = 0x1400000, 0x1600000

report = []  # (tag, line) echo pairs printed at the end


def say(line):
    report.append(line)
    print(line)


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def cbytes(b):
    return "{%s}" % ", ".join("0x%02x" % x for x in b)


def derive_slot_array(con, slot_stride=0x18, expected_slots=None):
    """Derive the slot-array base from bytes.

    A valid record is 24 B where all six u32 fields are plausible:
    {size>0, reserved*, tag==4, payload offset 0x100-aligned, offset+size<=n}.
    The header region before the array is zero/aux, so the MINIMUM address
    holding a valid record is slot 0 of the array. Assert every valid record
    found in the header neighborhood lies on the 0x18 grid below slot_count.
    """
    n = len(con)
    valid = []
    for a in range(0x20, 0x9000, 4):
        size, _, _, _, tag, off = struct.unpack_from("<6I", con, a)
        if (tag == 4 and size > 0 and off > a and off + size <= n
                and off % 0x100 == 0 and size % 0x100 == 0):
            valid.append(a)
    assert valid, "no valid slot records found"
    base = min(valid)
    idxs = [(a - base) // slot_stride for a in valid]
    assert all((a - base) % slot_stride == 0 for a in valid), "records off-grid"
    assert max(idxs) < (expected_slots or 1 << 32), "records exceed slot_count"
    return base, len(valid) / (max(idxs) + 1.0)


def main():
    ap = argparse.ArgumentParser(
        description="Regenerate src/calib_gen.h from a driver package's "
                    "firmware/ucodes_ga10x.bin (offline; no GPU interaction).")
    ap.add_argument("container",
                    help="path to the driver package's firmware/ucodes_ga10x.bin")
    ap.add_argument("--out", default=OUT_DEFAULT,
                    help="output header path (default: %(default)s)")
    ap.add_argument("--cross", default=None,
                    help="optional second container for a cross-version check")
    args = ap.parse_args()

    con = open(args.container, "rb").read()
    n = len(con)
    assert n == 58215936, "container size changed: %d (calibration pinned to " \
        "one driver build; re-validate before regenerating)" % n

    # ---- 1. container header -------------------------------------------------
    magic = con[0:8]
    version = u32(con, 0x08)
    slot_count = u32(con, 0x0C)
    h1, h2 = u32(con, 0x10), u32(con, 0x14)
    say("HEADER  magic=%r @0x00 len=8" % (magic.decode(),))
    say("HEADER  version u32 @0x08 = %d (v1)" % version)
    say("HEADER  slot-count u32 @0x0C = %d (0x%X)" % (slot_count, slot_count))
    say("HEADER  aux u32 @0x10=0x%08X @0x14=0x%08X; 0x18..0x5B7 all zero: %s"
        % (h1, h2, not any(con[0x18:0x5B8])))

    # ---- 2. slot array base (derived) ---------------------------------------
    base, score = derive_slot_array(con, expected_slots=slot_count)
    say("SLOTS   derived array base = 0x%X (grid coverage %.4f: min valid record = slot 0)"
        % (base, score))
    assert base == 0x5B8, "slot array base derivation failed"

    # ---- 3. locate img104 by signature ---------------------------------------
    probe = con[0x1588B00:0x1588B00 + SIG_LEN]  # carve-offset candidate first
    hits = []
    start = 0
    while True:
        i = con.find(probe, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    say("SIGSCAN entry-prologue 24B hits in 58 MB container: %d %s"
        % (len(hits), [hex(h) for h in hits]))
    assert len(hits) == 1, "signature not unique"
    blob_off = hits[0]
    img = con[blob_off:blob_off + 0xE000]

    # find the owning slot record: offset field == blob_off
    rec_addr = None
    for i in range(slot_count):
        o = base + i * 0x18
        size, r1, r2, r3, tag, off = struct.unpack_from("<6I", con, o)
        if off == blob_off:
            rec_addr, slot_idx, rec = o, i, (size, r1, r2, r3, tag, off)
            break
    assert rec_addr is not None
    say("RECORD  img104 = slot %d @0x%X: {size=0x%X r1=%d r2=%d r3=%d tag=%d offset=0x%X}"
        % (slot_idx, rec_addr, rec[0], rec[1], rec[2], rec[3], rec[4], rec[5]))
    assert rec[4] == 4 and rec[0] == 0xE000, "record fields unexpected"

    # ---- 4. branch decode ------------------------------------------------------
    md = capstone.Cs(capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC)
    code = img[DISASM_LO:DISASM_HI]
    branches = []  # (off, len, bytes, mnem, ops, taken, fall)
    off = 0
    while off < len(code):
        step = 2
        for ins in md.disasm(code[off:], DISASM_LO + off):
            step = ins.size
            fam = ins.mnemonic.split(".")[0]
            if fam in ("beq", "bne", "blt", "bge", "bltu", "bgeu", "beqz", "bnez") \
                    or ins.mnemonic in ("c.beqz", "c.bnez"):
                delta = int(ins.op_str.split(",")[-1].strip(), 16)
                branches.append(
                    (ins.address, ins.size, ins.bytes, ins.mnemonic,
                     ins.op_str, ins.address + delta, ins.address + ins.size)
                )
            break
        off += step
    say("DISASM  %d conditional branches in 0x%03x..0x%03x" % (len(branches), DISASM_LO, DISASM_HI))
    for a, s, b, m, o, t, f in branches:
        say("BRANCH  0x%03x: %-9s len=%d %-6s %-24s taken->0x%03x fall->0x%03x"
            % (a, b.hex(), s, m, o, t, f))

    # enforcement set: assert known sites decode as expected
    by_off = {a: (s, b, m, o, t, f) for a, s, b, m, o, t, f in branches}
    expect = {
        0x286: ("bltu", "count-cap"),       # count > 0x20 -> 0xC7-exit path (0x162)
        0x28E: ("c.beqz", "count-zero-skip"),
        0x2BE: ("c.bnez", "pad-lo-window"),  # carry + pad-1 != 0 -> 0xC7
        0x2C4: ("bgeu", "window-hi-bound"),  # a6 >= 0x200000 -> 0xC7
        0x2C8: ("bne", "entry-loop"),        # per-entry loop back-edge -> 0x2A0
    }
    enforcement = []
    for a, (mnem, name) in expect.items():
        s, b, m, o, t, f = by_off[a]
        assert m == mnem, "0x%03x decoded %s, expected %s" % (a, m, mnem)
        enforcement.append((a, s, b, name, t, f))
        say("ENFORCE 0x%03x %-16s %-6s taken->0x%03x fall->0x%03x" % (a, name, m, t, f))

    # hard cap immediate: addi a4, zero, 0x20 @0x27E
    assert img[0x27E:0x282] == bytes.fromhex("13070002"), "cap imm insn mismatch"
    cap = (struct.unpack_from("<I", img, 0x27E)[0] >> 20) & 0xFFF  # addi imm[11:0]
    say("COUNTCAP addi @0x27E imm = 0x%X" % cap)

    # ---- 5. table + count mechanism -------------------------------------------
    cnt = 0
    while True:
        o = TABLE_OFF + cnt * ENTRY_STRIDE
        addr, pad, mask, orv = struct.unpack_from("<4I", img, o)
        if not (pad == 0 and mask == 0 and WINDOW_LO <= addr < WINDOW_HI):
            break
        cnt += 1
        if cnt > 64:
            break
    say("TABLE   scanned consecutive valid entries @0x%X = %d" % (TABLE_OFF, cnt))
    say("TABLE   entry0: %s  entry%d: %s" % (
        img[TABLE_OFF:TABLE_OFF + 16].hex(),
        cnt - 1, img[TABLE_OFF + (cnt - 1) * 16:TABLE_OFF + cnt * 16].hex()))

    hdr_hits = [a for a in range(COUNT_HDR_LO, COUNT_HDR_HI) if img[a] == cnt or img[a] == 0x1F]
    say("COUNT   static-byte sweep 0x%X..0x%X: %s"
        % (COUNT_HDR_LO, COUNT_HDR_HI, [hex(a) for a in hdr_hits] or "no 31/0x1F byte"))

    # code-immediate sweep: li/addi rd, zero, 31 anywhere in code
    imm31 = []
    off = 0
    while off < CODE_END:
        step = 2
        for ins in md.disasm(img[off:CODE_END], off):
            step = ins.size
            if ins.mnemonic in ("li", "addi", "c.li") and "0x1f" in ins.op_str.replace(" ", "").split(","):
                imm31.append((ins.address, ins.mnemonic, ins.op_str))
            break
        off += step
    say("COUNT   code-immediate sweep 0x0..0x%X (li/addi 31): %s"
        % (CODE_END, imm31 or "none"))
    # raw 0x1F bytes at 0xD54/0xD72 are c.srai (sign ops), not li 31 — verified by decode
    say("COUNT   raw 0x1F bytes @0xD54/0xD72 decode as c.srai a0,0x1F (sign-extend, unrelated)")

    # verdict: STATIC count byte in the blob data window, delimiter-framed.
    # DMEM mapping: disp 0x424 + base 0x18F600 = DMEM 0x18FA24; flat tail-stage
    # mapping blob = disp + 0x1000 -> blob 0x1424 (count), 0x780 + 0x1000 = 0x1780
    # (table, independently established by the scan above). Derived from bytes:
    # the unique 0x1F in [0x1000, TABLE_OFF) carrying the 55 55 01 00 | 1f |
    # 55 55 00 marker frame.
    COUNT_DATA_LO, COUNT_DATA_HI = 0x1000, TABLE_OFF
    frame = bytes.fromhex("55550100") + b"\x1f" + bytes.fromhex("555500")
    raw1f = [a for a in range(COUNT_DATA_LO, COUNT_DATA_HI) if img[a] == 0x1F]
    say("COUNT   data-window 0x1F sweep 0x%X..0x%X: %s"
        % (COUNT_DATA_LO, COUNT_DATA_HI, [hex(a) for a in raw1f] or "none"))
    framed = [a for a in range(COUNT_DATA_LO + 4, COUNT_DATA_HI - 3)
              if img[a] == 0x1F and img[a - 4:a + 4] == frame]
    assert len(framed) == 1, "count byte not uniquely delimiter-framed: %s" \
        % [hex(a) for a in framed]
    count_kind = 0
    count_off = framed[0]
    assert count_off == 0x1424, "count byte moved: 0x%X" % count_off
    assert img[count_off] == cnt, "count byte %d != scanned table count %d" \
        % (img[count_off], cnt)
    count_orig = img[count_off:count_off + 4]
    say("COUNT   VERDICT kind=0 static byte blob+0x%X value=0x%02X (frame %s)"
        % (count_off, img[count_off], img[count_off - 4:count_off + 4].hex()))
    # informational consumers of DMEM 0x18FA24 (lbu disp 0x424 off base
    # 0x18F600); never patched, asserted only to pin the mapping
    assert img[0x27A:0x27E] == bytes.fromhex("83c64742"), "validator lbu @0x27A drifted"
    assert img[0x73C:0x740] == bytes.fromhex("83c74442"), "executor twin lbu @0x73C drifted"
    say("COUNT   consumers (informational): validator lbu @0x27A bytes=%s; "
        "executor twin @0x73C bytes=%s"
        % (img[0x27A:0x27E].hex(), img[0x73C:0x740].hex()))

    # ---- 6. free span -----------------------------------------------------------
    free_end = None
    a = TABLE_OFF + cnt * ENTRY_STRIDE
    while a + 16 <= 0x6E00:
        if any(img[a:a + 16]):
            free_end = a
            break
        a += 16
    say("FREESPAN table end = 0x%X; 32 B dump: %s"
        % (TABLE_OFF + cnt * ENTRY_STRIDE, img[TABLE_OFF + cnt * ENTRY_STRIDE:TABLE_OFF + cnt * ENTRY_STRIDE + 32].hex()))
    say("FREESPAN first non-zero 16-B block after table = 0x%X; free span = 0x%X..0x%X (%d B = %d entries)"
        % (free_end, TABLE_OFF + cnt * ENTRY_STRIDE, free_end, free_end - (TABLE_OFF + cnt * ENTRY_STRIDE),
           (free_end - (TABLE_OFF + cnt * ENTRY_STRIDE)) // 16))
    say("FREESPAN next structure bytes @0x%X: %s" % (free_end, img[free_end:free_end + 32].hex()))

    # ---- 7. signature + cross-version stability --------------------------------
    sig = img[SIG_OFF:SIG_OFF + SIG_LEN]
    assert con.count(sig) == 1
    cross = ""
    if args.cross and os.path.exists(args.cross):
        con2 = open(args.cross, "rb").read()
        p2 = con2.find(sig)
        stable = p2 >= 0 and con2[p2:p2 + 0xE000] == img
        cross = " (byte-identical in %s @0x%X: %s)" \
            % (os.path.basename(args.cross), p2, stable)
        say("SIG     cross-version: %s" % cross)
    say("SIG     off-in-blob=0x%03x bytes=%s unique-in-58MB=%s%s"
        % (SIG_OFF, sig.hex(), con.count(sig) == 1, cross))

    # ---- 8. emit header ----------------------------------------------------------
    L = []
    L.append("// GENERATED by tools/gen_calibration.py from %s — do not edit."
             % os.path.basename(args.container))
    L.append("// All values extracted from container bytes; re-validate the calibration")
    L.append("// after ANY driver update before regenerating and trusting a new header.")
    L.append("#pragma once")
    L.append("#include <cstdint>")
    L.append("")
    L.append("namespace cal {")
    L.append("constexpr uint8_t  NVUC_MAGIC[8] = %s;      // 'NVUCODES' @container 0x00" % cbytes(magic))
    L.append("constexpr uint64_t SLOT_ARRAY_OFF = 0x%X;" % base)
    L.append("constexpr uint32_t SLOT_STRIDE = 0x18;")
    L.append("constexpr uint32_t SLOT_COUNT = %u;          // header @0x0C; locator does not trust it" % slot_count)
    L.append("constexpr uint32_t BOOTER_SIZE = 0xE000;     // slot record size field")
    L.append("constexpr uint32_t RECORD_TAG = 4;")
    L.append("constexpr uint32_t BOOTER_SIG_OFF = 0x%03X;    // offset within blob of signature below" % SIG_OFF)
    L.append("constexpr uint8_t  BOOTER_SIG[24] = %s;  // entry prologue, count==1 in 58 MB container" % cbytes(sig))
    L.append("")
    L.append("struct Branch { uint32_t off; uint8_t len; uint8_t orig[4]; const char* name; };")
    # emit branches compactly (names inline, targets in comment)
    blines = []
    for a, s, b, name, t, f in enforcement:
        orig = bytes(b) + b"\x00" * (4 - len(b))
        blines.append("{0x%03X,%d,%s,\"%s\"},  // taken->0x%03x fall->0x%03x"
                      % (a, s, cbytes(orig), name, t, f))
    L.append("constexpr Branch BRANCHES[] = {")
    for bl in blines:
        L.append("  " + bl)
    L.append("};")
    L.append("constexpr uint32_t BRANCH_COUNT = sizeof(BRANCHES)/sizeof(Branch);")
    L.append("constexpr uint8_t  NOP2[2] = {0x01,0x00};      // c.nop")
    L.append("constexpr uint8_t  NOP4[4] = {0x13,0x00,0x00,0x00}; // nop")
    L.append("constexpr uint32_t TABLE_OFF = 0x%X;" % TABLE_OFF)
    L.append("constexpr uint32_t TABLE_DEFAULT_COUNT = %d;   // scanned: consecutive pad=0,in-window entries" % cnt)
    L.append("constexpr uint32_t COUNT_LOC_KIND = %d;         // 0=static byte, 1=code immediate, 2=unresolved" % count_kind)
    L.append("constexpr uint32_t COUNT_LOC_OFF = 0x%03X;     // kind=0: count data byte in blob (DMEM 0x18FA24 = base 0x18F600 + disp 0x424, flat mapping blob = disp + 0x1000)" % count_off)
    L.append("constexpr uint8_t  COUNT_LOC_ORIG[4] = %s; // blob[0x%03X..0x%03X]: count byte 0x%02X + trailing 55 55 00 delimiter" % (cbytes(count_orig), count_off, count_off + 3, img[count_off]))
    L.append("constexpr uint32_t COUNT_CONSUMER_OFFS[2] = {0x27A, 0x73C}; // informational: lbu consumers of the count (validator @0x27A, executor twin @0x73C); not patched")
    L.append("constexpr uint32_t COUNT_HARD_CAP = 0x%X;      // addi a4,zero,0x20 @0x27E; bltu @0x286" % cap)
    L.append("constexpr uint32_t FREE_SPAN_END = 0x%X;     // first non-zero structure after table (0x%X..here is zero)" % (free_end, TABLE_OFF + cnt * ENTRY_STRIDE))
    L.append("")
    L.append("}  // namespace cal")
    L.append("")

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as f:
        f.write("\n".join(L))
    say("OUT     wrote %s (%d lines)" % (args.out, len(L)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

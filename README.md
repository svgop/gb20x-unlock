<div align="center">

# ⚡ gb20x-unlock

**The first RTX 50-series tensor-rate unlock tool.**

*Your GeForce runs AI math at half speed. This exists to change that.*

[![Status](https://img.shields.io/badge/status-experimental-orange)](https://github.com/svgop/gb20x-unlock/releases)
[![Version](https://img.shields.io/badge/version-0.1.0--experimental-blue)](https://github.com/svgop/gb20x-unlock/releases/tag/v0.1.0-experimental)
[![License](https://img.shields.io/badge/license-CC%20BY--NC%204.0-lightgrey)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-informational)](#installation)
[![Language](https://img.shields.io/badge/C%2B%2B-17-blueviolet)](Makefile)
[![Deps](https://img.shields.io/badge/dependencies-none-success)](#building-from-source)

[Features](#-features) · [How It Works](#-how-it-works) · [Install](#-installation) · [Usage](#-usage) · [Safety](#%EF%B8%8F-safety-design) · [FAQ](#-faq)

</div>

---

> [!CAUTION]
> **EXPERIMENTAL — NOT YET HARDWARE-VALIDATED. USE ENTIRELY AT YOUR OWN RISK.**
> This tool edits a firmware container your driver loads at boot. A failed patch can
> prevent boot until a **full power cycle** (unplug power, wait 10 s, replug).
> Always `dryrun` first · always keep the `.bak` backup · read [Safety Design](#%EF%B8%8F-safety-design).

---

## 📌 TL;DR

| | |
|---|---|
| **What** | Offline patcher for the RTX 5090 / 5080 / 5070 / 5060 (GB202/GB203) tensor-core throttle |
| **Throttle** | FP16/BF16/FP8 matrix math (FP32-accumulate) capped at **half rate** on consumer silicon |
| **Method** | Extends a register-write table the bootloader **already executes** — no exploit, no driver mod, no VBIOS flash |
| **Footprint** | **32 bytes** changed in a 58 MB file · reversible byte-for-byte |
| **Lineage** | Successor to `gpu-unlock` (30-series) and `gpu-unlock-ada` (40-series) |
| **Cost** | Free, open source, CC BY-NC 4.0 |

**Who this is for:** local AI / LLM inference, LoRA fine-tuning, diffusion (text-to-image, text-to-video), long-prompt prefill — the exact workloads the throttle bites. Memory-bound work (token decode, INT8, NVFP4) is unaffected.

**Reference ceiling** *(achieved by the 30/40-series lineage, not yet measured on 50-series)*:

| GPU | Metric | Before | After |
|---|---|---:|---:|
| RTX 3090 Ti | BF16 tensor | 87.5 TFLOPS | **157.4** |
| RTX 4090 | FP16 tensor | 165.6 TFLOPS | **331.6** |
| RTX 5090 | FP16/BF16 tensor | ~210 TFLOPS *(est.)* | **~2× ceiling** *(unvalidated)* |

---

## ✨ Features

- 🔓 **Two delivery modes** — `append` (extends the writer table; fully static) and `--replace` (overwrites chosen slots; staging-independent fallback)
- 🛡️ **Fail-safe by design** — every patch site verified against pinned original bytes; driver-version drift **aborts** (exit 2) instead of corrupting
- ↩️ **Byte-exact unpatch** — `restore` reverts from backup; verified SHA-256-identical to the pristine original
- ⚙️ **Per-tile support** — `--tiles N` writes per-tile selector instances (`0x8483E0/E4 + i·0x4000`), the lesson learned from 30-series eGPU testing
- 🧰 **Zero dependencies** — one C++17 translation pair; builds on g++, MinGW, MSVC
- 🔁 **Recalibratable** — `tools/gen_calibration.py` re-derives every constant from any driver's bytes

---

## 🧠 How It Works

```
 Driver package                    GPU boot chain
┌──────────────────────┐          ┌─────────────────────────────────────┐
│ ucodes_ga10x.bin     │          │ GPU power-on                        │
│  └─ img104 (loader)  │ ───────► │  └─ loader executes writer table:   │
│      └─ writer table │          │      *addr = (*addr & mask) | value │
│         [31 entries] │          │      … 31 stock register writes     │
│                      │          │      + 3 appended by this tool:     │
│  THIS TOOL EDITS     │          │        SS0   ← full-rate            │
│  32 BYTES, OFFLINE   │          │        SS1   ← full-rate            │
│                      │          │        EN    ← 1                    │
└──────────────────────┘          └─────────────────────────────────────┘
```

1. The driver ships `ucodes_ga10x.bin` — a `NVUCODES` packfile containing a plaintext 57 KB RISC-V machine-mode boot loader.
2. That loader natively executes the embedded writer table at every boot — NVIDIA's own register-init mechanism.
3. A five-branch validator gates entries (`pad == 0`, a 2 MB address window, count cap).
4. **This tool:** NOPs the five enforcement branches · appends three selector-register entries (`0x8283E0/E4/E8`) · bumps the count. 32 bytes, total.
5. The full-rate values follow the 30/40-series lineage (`0x88888888` / `0x8`).

<details>
<summary><b>🔬 Deep dive: why the lock is software, not fuses</b></summary>

The consumer/professional discriminator was long believed to be fuse-enforced. Full
static analysis of the 615.78.08 firmware shows otherwise: the lock is a
**chip-keyed configuration** — hardware ID (`NV_PMC_BOOT_42`) selects a halspec row,
which selects a capability byte, which gates RM's own clock path. RM **never writes
full-rate values** (verified by exhaustive scan — zero unlock-value writes in 5.5 M
instructions). The same silicon runs full rate in the RTX PRO 6000. The unlock
therefore writes the selector registers directly, through the loader's native table.

</details>

---

## 📦 Installation

### Linux — .deb

```bash
sudo apt install ./gb20x-unlock_0.1.0.experimental1_amd64.deb
gb20x-unlock
```

### Linux — AppImage

```bash
chmod +x gb20x-unlock-0.1.0-experimental1-x86_64.AppImage
./gb20x-unlock-0.1.0-experimental1-x86_64.AppImage
```

### Building from source

```bash
make                                                 # Linux (g++)
make CXX=x86_64-w64-mingw32-g++ TARGET=gb20x-unlock.exe   # Windows (MinGW)
cl /std:c++17 /EHsc /O2 src\main.cpp src\lib.cpp /Fe:gb20x-unlock.exe   # Windows (MSVC)
```

---

## 🖥️ Usage

```bash
gb20x-unlock inspect  FILE             # parse container, show loader + table state
gb20x-unlock dryrun   FILE             # patch a COPY in memory, verify, report  ← START HERE
gb20x-unlock patch    FILE --yes       # backup + patch the real file
gb20x-unlock verify   FILE             # check patched state
gb20x-unlock restore  FILE             # unpatch — byte-exact revert from FILE.bak
```

`FILE` = your driver's `firmware/ucodes_ga10x.bin`.

| Option | Default | Meaning |
|---|---|---|
| `--ss0` | `0x88888888` | SS0 (selector 0) value |
| `--ss1` | `0x8` | SS1 (selector 1) value |
| `--en`  | `0x1` | Group-enable value |
| `--tiles N` | `0` | Also write per-tile selector instances |
| `--replace --slots a,b,c` | — | Overwrite existing slots (staging-independent) |
| `--emit PATH` | — | Dryrun: write the patched copy for inspection |

| Exit code | Meaning |
|---:|---|
| `0` | OK |
| `2` | **Calibration mismatch** — driver version differs; tool aborted, file untouched |
| `3` | I/O error |
| `4` | Usage error |
| `5` | Plan/capacity error |

> [!IMPORTANT]
> `patch` refuses to run without `--yes`. Run `dryrun` first, every time.

---

## 🛡️ Safety Design

| Layer | Guarantee |
|---|---|
| **Verify-then-write** | Every patch site matched against pinned original bytes first — drift aborts, never guesses |
| **Transactional** | `.bak` backup before any write; temp-file + atomic rename |
| **Diff verification** | Every changed byte must lie inside the intended edit regions, or failure is reported |
| **Byte-exact unpatch** | `patch → restore` proven SHA-256-identical to pristine in the test suite |
| **Honest limits** | Full-rate values not yet confirmed on 50-series hardware; runtime staging is an open question (`--replace` is the fallback); a bad entry can hard-reset the boot |

---

## 🗺️ Roadmap

- [x] Static mechanism analysis (chip-keyed lock chain, adversarially verified)
- [x] Offline patcher, both delivery modes
- [x] Linux .deb + AppImage packaging
- [x] Dryrun-verified test suite (roundtrip byte-identical)
- [ ] **Hardware validation** (selector values · tile count · staging propagation) ← *this is where "experimental" ends*
- [ ] Windows binary release
- [ ] Calibration presets for future driver branches

---

## ❓ FAQ

<details>
<summary><b>Does this touch my driver, VBIOS, or kernel?</b></summary>

No. It edits exactly one file — the firmware container — offline. No kernel module,
no driver files, no VBIOS flash, no exploit.

</details>

<details>
<summary><b>Can it brick my card?</b></summary>

It cannot reflash anything — recovery is restoring the file (or reinstalling the
driver). But a patch whose entries hit unsupported addresses can **wedge the boot**
until a full power cycle. That's why drift-abort and dryrun exist. At your own risk.

</details>

<details>
<summary><b>Will this help gaming / crypto / inference chat?</b></summary>

No. Memory-bound paths (token decode, INT8, NVFP4, raster) were never throttled.
The win targets tensor-saturating compute: LoRA, diffusion, prefill, batch inference.

</details>

<details>
<summary><b>Why is it "experimental" if the method is proven on 30/40-series?</b></summary>

The delivery vehicle is new for 50-series and the full-rate register values are not
yet hardware-confirmed. The tool ships with drift-abort and byte-exact unpatch so
early adopters can test safely and report.

</details>

---

## 🙏 Credits & Lineage

This tool is one chapter of a published research lineage:

| Project | Contribution |
|---|---|
| [`gpu-unlock`](https://github.com/Zagitta/gpu-unlock) — Zagitta | 30-series (Ampere) unlock; boot-time payload pattern |
| [`gpu-unlock-ada`](https://github.com/JustAResearcher/gpu-unlock-ada) — JustAResearcher | 40-series (Ada) unlock; pinned-input discipline |
| [`AD103_win_unlocker`](https://huggingface.co/TOTORONG/AD103_win_unlocker) — TOTORONG | Windows UEFI variant; Ada register tables |
| [`cmpunlocker`](https://github.com/d3dx9/cmpunlocker) — 170th-Street community | CMP 170HX; writer-table mechanism |
| [**A Canary in the Crypto Mine**](https://zenodo.org/records/20916112) — Jon Pry | Foundational secure-coprocessor analysis |

---

## 📄 License

Code and documentation: **[CC BY-NC 4.0](LICENSE)** — attribution required, **no commercial use**.
See [`NOTICE.md`](NOTICE.md) for the full terms and trademark disclaimer.

*NVIDIA, GeForce, and RTX are trademarks of NVIDIA Corporation. This independent research project is not affiliated with or endorsed by NVIDIA.*

<div align="center">

**⭐ If this advanced the state of the art for your hardware, star the repo.**

*Experimental · Not hardware-validated · Use at your own risk*

</div>

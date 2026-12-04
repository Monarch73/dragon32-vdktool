# vdktool

A fast, zero-dependency Go CLI tool for **inspecting, listing, extracting, detokenizing, and disassembling** **Dragon 32 / Dragon 64** `.vdk` virtual floppy disk images (DragonDOS filesystem).

Designed for retro-computing enthusiasts, archivists, and AI-assisted reverse engineering.

---

## Features

- **VDK Virtual Disk Reader** — Parses `.vdk` headers (`"dk"` magic, geometry, write-protect flag, embedded disk names) and reads raw 256-byte sectors by CHS or 0-based Logical Sector Number (LSN).
- **DragonDOS Filesystem Support** — Validates Track 20 geometry checksums (`0xFC..0xFF`), reports sector bitmap usage, parses 25-byte directory entries (including multi-extent continuation chains, protected & deleted slots), and extracts files with optional `--strip-header` for the 9-byte `$55..$AA` DragonDOS file header.
- **Dragon 32 / DragonDOS BASIC Detokenizer** — Converts tokenized `.BAS` (and BASIC-typed `.BIN`) programs directly into readable plain-text BASIC, covering both Extended Color BASIC and DragonDOS extension tokens (`FREAD`, `FWRITE`, `CREATE`, `ERROR`, `FROM`, `FREE`, `ERR`, `ERL`, etc.).
- **MC6809E Disassembler & Static Analyzer** — Recursive-descent (or `--linear`) Motorola 6809E disassembler that separates code from data, builds labeled subroutine/branch cross-references, extracts ASCII string tables, annotates Dragon 32 hardware & ROM addresses (PIA0/PIA1, SAM, WD2797 FDC, VDG, ROM routines), and outputs either human/AI-readable `.asm` or structured `--json`.
- **Automatic Tape-to-Disk Wrapper Detection** — Recognizes 1980s DragonDOS 6809E tape-to-disk loaders wrapping either embedded BASIC programs (prompting to detokenize straight to `<NAME>.bas.txt`) or relocated 6809E machine-code games (`--unwrap` / `--no-unwrap`).

---

## Quick Start

### Prerequisites

- [Go](https://go.dev/) 1.21+ (uses only the Go standard library)

### Build & Test

```bash
go test ./...
go build -o vdktool ./cmd/vdktool
```

On Windows:

```powershell
go test ./...
go build -o vdktool.exe ./cmd/vdktool
```

---

## Example Output

### Listing a DragonDOS `.vdk` Disk

```text
$ vdktool list disk.vdk
NAME          SIZE   SECTORS  FLAGS  TYPE   LOAD   EXEC
GAME.BIN      11596  46       -      BIN    $0C00  $0C00
MENU.BAS      1238   5        -      BASIC  $2401  $8B8D
SHOOTER.BIN   28774  113      -      BIN    $0C00  $0C00
DISKDATA.DAT  5      1        -      RAW    -      -

4 file(s), 41613 bytes; 555 free sectors (142080 bytes free)
```

### Automatic Wrapper Detection on `disasm`

```text
$ vdktool disasm disk.vdk GAME.BIN
Detected wrapper: DragonDOS tape-to-disk loader wrapping a Dragon 32 BASIC program (233 lines, relocated to $1E01, payload offset 0x70)
Detokenize embedded BASIC to "GAME.bas.txt"? [Y/n]: y
wrote 233 BASIC lines to GAME.bas.txt
```

### Annotated MC6809E Disassembly

```asm
; ============================================================================
; Dragon 32 MC6809E Disassembly: SHOOTER.BIN
; Load Range:  $0600 - $7600 (28673 bytes)
; Entry Point: $1210
; Mode:        recursive-descent
; Coverage:    7139 bytes code (3482 instructions, 72 subroutines), 21534 bytes data
; ============================================================================

entry_0C00:
0C00  7FFF48       CLR   $FF48                  ; FDC_LATCH: DragonDOS drive/motor/density/NMI latch
0C03  8EB3BA       LDX   #$B3BA                 ; ROM_COLD_START: Dragon 32 ROM cold-start / system init
0C06  CE0200       LDU   #$0200
0C09  5F           CLRB
0C0A  BDB7CC       JSR   ROM_MEMCPY             ; $B7CC Copy B bytes (0=256) from X to U
```

---

## Commands Reference

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `vdktool info <disk.vdk>` | — | Show VDK header metadata, geometry, and DragonDOS sector usage |
| `vdktool list [--all] <disk.vdk>` | `ls` | List files with size, sectors, flags, DragonDOS type, and load/exec addresses |
| `vdktool extract [flags] <disk.vdk> [FILE ...]` | `x` | Extract all or selected files (`-o <dir>`, `--strip-header`, `--detokenize`, `--disasm`, `--force`, `--all`) |
| `vdktool detokenize [-o <file>] <disk.vdk> <FILE>` | `bas` | Detokenize a BASIC file (also accepts a standalone extracted `.bas`/`.bin` file) |
| `vdktool disasm [flags] <disk.vdk> <FILE>` | `dis`, `decompile` | Disassemble & analyze a 6809E binary (also accepts a standalone `.bin` file) |

### Key `disasm` Flags

| Flag | Description |
| :--- | :--- |
| `-o <file>` | Write output to a file instead of stdout |
| `--unwrap` | Automatically detokenize wrapped BASIC or unwrap relocated 6809E code without prompting |
| `--no-unwrap` | Skip wrapper detection and disassemble the raw binary as-is |
| `--json` | Emit structured JSON (summary, subroutines, hardware/ROM refs, strings, instructions) |
| `--linear` | Linear disassembly sweep instead of recursive descent |
| `--load <hex>` | Override load address (e.g. `$0600` or `0x0600`) |
| `--exec <hex>` | Override execution entry point |
| `--offset <hex>` | Skip leading payload bytes (for manually inspecting relocated payloads) |
| `--entry <hex,...>` | Comma-separated extra entry addresses for recursive descent |

---

## Common Workflows

```bash
# Unpack an entire disk + detokenized BASIC (.txt) + 6809E disassemblies (.asm) in one command
vdktool extract disk.vdk -o ./extracted --detokenize --disasm

# Detokenize a BASIC program straight from a disk image
vdktool detokenize disk.vdk MENU.BAS -o MENU.bas.txt

# Unwrap and export a relocated 6809E game to JSON for automated / AI analysis
vdktool disasm disk.vdk SHOOTER.BIN --unwrap --json -o SHOOTER.json

# Manually disassemble a relocated payload or inspect specific entry points
vdktool disasm disk.vdk SHOOTER.BIN --entry 0C3A
vdktool disasm disk.vdk SHOOTER.BIN --offset 0x5C --load 0x0600 --exec 0x1210 -o SHOOTER.asm
```

---

## Project Structure

```text
.
├── go.mod
├── cmd/vdktool/          # CLI subcommands (info, list, extract, detokenize, disasm)
└── internal/
    ├── vdk/              # VDK container header & CHS/LSN sector reader
    ├── dragondos/        # DragonDOS Track 20 geometry, directory & file extractor
    ├── basic/            # Dragon 32 & DragonDOS BASIC detokenizer
    └── m6809/            # MC6809E decoder, Dragon 32 symbols, analyzer & wrapper detector
```

---

## Technical References

- VDK container layout and MC6809E opcode tables cross-checked against [XRoar](https://www.6809.org.uk/xroar/) (`vdisk.c` and `mc6809_trace.c`).
- DragonDOS Track 20 directory format, `$55..$AA` file header, and Dragon 32 hardware/ROM memory map from community Dragon 32/64 technical documentation.

---
name: vdktool
description: >-
  Inspects, lists, extracts, detokenizes Dragon 32/DragonDOS BASIC programs, and
  disassembles Motorola MC6809E binaries from Dragon 32/64 .vdk virtual floppy
  disk images using vdktool. Use this skill when the user wants to analyze a
  .vdk image, recover BASIC source from .BAS or wrapped .BIN files, disassemble
  6809E machine code, or reverse-engineer Dragon 32 software.
---

# vdktool — Dragon 32/64 `.vdk` Analysis & Reverse-Engineering Skill

Use `vdktool` to work with Dragon 32 / Dragon 64 DragonDOS `.vdk` floppy images, tokenized BASIC files, and Motorola MC6809E binaries.

## 1. Ensure the Binary Is Available

Check whether `vdktool` (or `vdktool.exe` on Windows) is on `PATH` or in the `vdktool` repository root. If not built yet:

```bash
go build -o vdktool ./cmd/vdktool        # Linux/macOS
go build -o vdktool.exe ./cmd/vdktool    # Windows
```

Verify with `go test ./...` if modifying `vdktool` itself.

## 2. Standard Inspection & Extraction Workflow

1. **Inspect container & DragonDOS geometry:**
   ```bash
   vdktool info <disk.vdk>
   ```
   Confirm `DragonDOS: valid` (Track 20 geometry checksum `0xFC..0xFF`). If invalid, report that the image is likely OS-9, DeltaDOS, or a non-DragonDOS boot disk.

2. **List files and DragonDOS headers:**
   ```bash
   vdktool list <disk.vdk>          # active files
   vdktool list --all <disk.vdk>    # include deleted directory slots
   ```
   Note the `TYPE` column (`BASIC`, `BIN`, or `RAW`) and `LOAD`/`EXEC` addresses. A `.BIN` filename can still have DragonDOS header type `BASIC`, or wrap a cassette BASIC program inside a 6809E loader.

3. **Extract files:**
   ```bash
   # Raw extraction (preserves 9-byte DragonDOS $55..$AA header)
   vdktool extract <disk.vdk> [FILE ...] -o <outdir> --force

   # Strip 9-byte DragonDOS header
   vdktool extract <disk.vdk> <FILE> -o <outdir> --strip-header --force

   # Bulk extract + detokenized .txt + disassembled .asm
   vdktool extract <disk.vdk> -o <outdir> --detokenize --disasm --force
   ```

4. **Detokenize Dragon 32 / DragonDOS BASIC:**
   ```bash
   vdktool detokenize <disk.vdk> <FILE> -o <out.bas.txt>
   vdktool detokenize <extracted.bas> -o <out.bas.txt>
   ```
   `detokenize` automatically strips the 9-byte `$55 01 ... $AA` header, passes through plain-ASCII `,A` BASIC files, and unwraps DragonDOS tape-to-disk `.BIN` loaders that embed a BASIC program.

5. **Disassemble & analyze MC6809E `.BIN` files:**
   > **Important for non-interactive agents:** Always pass `--unwrap` or `--no-unwrap` so `disasm` never blocks waiting on an interactive `[Y/n]` wrapper prompt.

   ```bash
   # Auto-unwrap detected BASIC or relocated 6809E wrappers
   vdktool disasm <disk.vdk> <FILE> --unwrap -o <out.asm>

   # Structured JSON output (subroutines, hardware/ROM refs, strings, instructions)
   vdktool disasm <disk.vdk> <FILE> --unwrap --json -o <out.json>

   # Inspect the raw wrapper/loader stub without unwrapping
   vdktool disasm <disk.vdk> <FILE> --no-unwrap -o <loader.asm>
   ```

## 3. Handling Custom / Multi-Stage 6809E Loaders

If `--unwrap` does not automatically detect a custom loader and the disassembly header reports very few code bytes (e.g., 20–60 bytes followed by thousands of data bytes):

1. Look for `CLR $FF48`, `ROM_MEMCPY` (`$B7CC`), or `LDX`/`LDU`/`LDY` copy loops in the initial stub.
2. Add secondary stub addresses with `--entry`:
   ```bash
   vdktool disasm <disk.vdk> <FILE> --no-unwrap --entry 0C3A,0C5C
   ```
3. Once you identify the payload offset, relocated load address, and execution target (or `--linear` for jump-table-heavy binaries), re-run:
   ```bash
   vdktool disasm <disk.vdk> <FILE> --offset <hex> --load <hex> --exec <hex> -o <game.asm>
   ```
   - If the relocated stub sets `TXTTAB` (`STX <$19`, typically `$1E01`) and jumps to ROM `RUN` (`JMP $849F`), slice the payload at `txttab - relocStart` and pass it to `vdktool detokenize`.

## 4. Verification Checklist

- **`info`**: Confirm `DragonDOS: valid` and check whether `Truncated` is reported.
- **`list` / `detokenize`**: Check `stderr` for header length mismatches or unknown token warnings (`<$XX>` / `<$FF$XX>`).
- **`disasm`**: Review the header summary (`Coverage`, `Discovered Subroutines`, `Hardware / ROM / External References`, and `ASCII Strings in Data Regions`) before diving into the instruction listing.

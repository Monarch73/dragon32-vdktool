# vdktool

A standalone Go CLI utility to inspect, list, extract, detokenize (Dragon 32/DragonDOS BASIC), and disassemble/analyze (Motorola 6809E machine code) files from Dragon 32/64 `.vdk` virtual floppy disk images.

## Build & Test

```powershell
go test ./...
go build -o vdktool.exe ./cmd/vdktool
```

## Usage

```powershell
# Show VDK header metadata and DragonDOS volume summary
.\vdktool.exe info c:\work\agent-coding\games_19.vdk

# List all files in the DragonDOS directory (use --all to include deleted slots)
.\vdktool.exe list c:\work\agent-coding\games_19.vdk

# Extract all files (add --detokenize and --disasm to also generate .txt and .asm files)
.\vdktool.exe extract c:\work\agent-coding\games_19.vdk -o .\extracted --detokenize --disasm

# Detokenize a BASIC file directly from a VDK image (or from an extracted file)
.\vdktool.exe detokenize c:\work\agent-coding\games_19.vdk M.BAS
.\vdktool.exe detokenize .\extracted\M.BAS -o M.bas.txt

# Disassemble & analyze a 6809E BIN file into AI/human-readable annotated ASM (or --json)
# Automatically detects DragonDOS tape-to-disk wrappers (embedded BASIC or relocated 6809 code)
# and prompts to detokenize to <NAME>.bas.txt or unwrap the relocated payload!
.\vdktool.exe disasm c:\work\agent-coding\games_19.vdk QUEST.BIN
.\vdktool.exe disasm c:\work\agent-coding\games_19.vdk QUEST.BIN --unwrap -o QUEST.bas.txt
.\vdktool.exe disasm c:\work\agent-coding\games_19.vdk ATTACK.BIN --unwrap -o ATTACK.asm
.\vdktool.exe disasm c:\work\agent-coding\games_19.vdk ATTACK.BIN --unwrap --json -o ATTACK.json

# Skip wrapper detection, or override load/exec/offset/entry manually
.\vdktool.exe disasm c:\work\agent-coding\games_19.vdk QUEST.BIN --no-unwrap
.\vdktool.exe disasm .\extracted\PILLAR.BIN --linear
.\vdktool.exe disasm c:\work\agent-coding\games_19.vdk ATTACK.BIN --entry 0C3A
.\vdktool.exe disasm c:\work\agent-coding\games_19.vdk ATTACK.BIN --offset 0x5C --load 0x0600 --exec 0x1210
```

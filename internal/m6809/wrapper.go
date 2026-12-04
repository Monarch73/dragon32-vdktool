package m6809

import (
	"encoding/binary"
	"fmt"

	"vdktool/internal/basic"
	"vdktool/internal/dragondos"
)

// WrapperKind classifies a detected 6809 machine-code loader wrapper.
type WrapperKind int

const (
	WrapperNone WrapperKind = iota
	WrapperEmbeddedBASIC
	WrapperRelocatedCode
)

// WrapperInfo describes a detected tape-to-disk / relocator wrapper inside a BIN file.
type WrapperInfo struct {
	Kind          WrapperKind
	Description   string
	PayloadOffset int    // byte offset inside the BIN payload (after 9-byte DragonDOS header)
	PayloadLength int    // byte length of wrapped payload
	RelocLoadAddr uint16 // target RAM address after relocation
	RelocExecAddr uint16 // target execution address after relocation (0 for BASIC)
	BasicLineCnt  int    // number of detokenized BASIC lines (when Kind == WrapperEmbeddedBASIC)
}

// DetectWrapper inspects a DragonDOS BIN file (with or without its 9-byte $55..$AA header)
// for a 6809E loader wrapper around either a tokenized Dragon 32 BASIC program or a
// relocated 6809E machine-code payload.
func DetectWrapper(fileData []byte) (*WrapperInfo, bool) {
	payload := fileData
	var loadAddr uint16
	if hdr, ok := dragondos.ParseFileHeader(fileData); ok {
		if hdr.Type != dragondos.FileTypeBinary {
			return nil, false
		}
		loadAddr = hdr.LoadAddress
		payload = fileData[dragondos.DragonDOSHeaderLength:]
		if int(hdr.Length) <= len(payload) {
			payload = payload[:hdr.Length]
		}
	}
	if len(payload) < 32 {
		return nil, false
	}

	// 1. Scan early loader area (first 192 bytes) for a 6809 block-relocation loop:
	//    LDX #src (8E xxxx), LDU #dst (CE yyyy), LDY #len (10 8E zzzz),
	//    followed by LDA ,X+/STA ,U+ (forward: A6 80 A7 C0) or
	//    LDA ,-X/STA ,-U (backward: A6 82 A7 C2), LEAY -1,Y (31 3F), BNE -8 (26 F8),
	//    and an eventual JMP $xxxx (7E tttt).
	scanLimit := len(payload)
	if scanLimit > 192 {
		scanLimit = 192
	}

	for off := 0; off+20 <= scanLimit; off++ {
		if payload[off] != 0x8E || payload[off+3] != 0xCE || payload[off+6] != 0x10 || payload[off+7] != 0x8E {
			continue
		}
		srcReg := binary.BigEndian.Uint16(payload[off+1 : off+3])
		dstReg := binary.BigEndian.Uint16(payload[off+4 : off+6])
		copyLen := binary.BigEndian.Uint16(payload[off+8 : off+10])
		if copyLen == 0 {
			continue
		}

		var backward bool
		switch {
		case payload[off+10] == 0xA6 && payload[off+11] == 0x80 && payload[off+12] == 0xA7 && payload[off+13] == 0xC0:
			backward = false
		case payload[off+10] == 0xA6 && payload[off+11] == 0x82 && payload[off+12] == 0xA7 && payload[off+13] == 0xC2:
			backward = true
		default:
			continue
		}

		// Verify LEAY -1,Y (31 3F) and BNE loop (26 F8).
		if payload[off+14] != 0x31 || payload[off+15] != 0x3F || payload[off+16] != 0x26 || payload[off+17] != 0xF8 {
			continue
		}

		// Locate the JMP $xxxx right after the loop (optionally preceded by ANDCC #$AF).
		jmpOff := off + 18
		if jmpOff+2 <= len(payload) && payload[jmpOff] == 0x1C {
			jmpOff += 2 // skip ANDCC #imm
		}
		if jmpOff+3 > len(payload) || payload[jmpOff] != 0x7E {
			continue
		}
		jmpTarget := binary.BigEndian.Uint16(payload[jmpOff+1 : jmpOff+3])

		var srcStart, dstStart uint16
		if backward {
			srcStart = srcReg - copyLen
			dstStart = dstReg - copyLen
		} else {
			srcStart = srcReg
			dstStart = dstReg
		}

		relocOff := int(srcStart) - int(loadAddr)
		if relocOff < 0 || relocOff >= len(payload) {
			continue
		}
		relocLen := int(copyLen)
		if relocOff+relocLen > len(payload) {
			relocLen = len(payload) - relocOff
		}

		// Check if the relocated payload starts with a Dragon 32 BASIC launcher stub:
		//   LDX #txttab (8E xxxx), STX <$19 (9F 19), LDX #vartab (8E yyyy), STX <$1B (9F 1B), ... JMP $849F
		if info, ok := detectBASICLauncher(payload, relocOff, dstStart); ok {
			return info, true
		}

		return &WrapperInfo{
			Kind:          WrapperRelocatedCode,
			Description:   fmt.Sprintf("DragonDOS tape-to-disk relocator (payload offset 0x%X -> $%04X, entry $%04X)", relocOff, dstStart, jmpTarget),
			PayloadOffset: relocOff,
			PayloadLength: relocLen,
			RelocLoadAddr: dstStart,
			RelocExecAddr: jmpTarget,
		}, true
	}

	// 2. Fallback: direct (non-relocating) BASIC wrapper in the first 256 bytes.
	if info, ok := detectBASICLauncher(payload, 0, loadAddr); ok {
		return info, true
	}

	return nil, false
}

// detectBASICLauncher checks for Dragon 32 BASIC pointer setup (STX <$19 / STX <$1B / JMP $849F)
// starting near stubOff (relocated to stubBaseAddr) and validates the embedded BASIC payload.
func detectBASICLauncher(payload []byte, stubOff int, stubBaseAddr uint16) (*WrapperInfo, bool) {
	scanEnd := stubOff + 64
	if scanEnd > len(payload) {
		scanEnd = len(payload)
	}

	var txttab, vartab uint16
	foundTxttab := false
	foundVartab := false
	foundRun := false

	for i := stubOff; i+3 <= scanEnd; i++ {
		// LDX #$xxxx followed by STX <$19 (TXTTAB)
		if i+5 <= scanEnd && payload[i] == 0x8E && payload[i+3] == 0x9F && payload[i+4] == 0x19 {
			txttab = binary.BigEndian.Uint16(payload[i+1 : i+3])
			foundTxttab = true
		}
		// LDX #$xxxx followed by STX <$1B (VARTAB)
		if i+5 <= scanEnd && payload[i] == 0x8E && payload[i+3] == 0x9F && payload[i+4] == 0x1B {
			vartab = binary.BigEndian.Uint16(payload[i+1 : i+3])
			foundVartab = true
		}
		// JMP $849F (Dragon 32 ROM BASIC RUN)
		if payload[i] == 0x7E && payload[i+1] == 0x84 && payload[i+2] == 0x9F {
			foundRun = true
		}
	}

	if !foundTxttab || !foundRun {
		return nil, false
	}

	rel := int(txttab) - int(stubBaseAddr)
	basicOff := stubOff + rel
	if basicOff < 0 || basicOff >= len(payload) {
		return nil, false
	}

	basicLen := len(payload) - basicOff
	if foundVartab && vartab > txttab {
		if want := int(vartab - txttab); want <= basicLen {
			basicLen = want
		}
	}

	res, err := basic.Detokenize(payload[basicOff : basicOff+basicLen])
	if err != nil || len(res.Lines) == 0 {
		return nil, false
	}

	return &WrapperInfo{
		Kind:          WrapperEmbeddedBASIC,
		Description:   fmt.Sprintf("DragonDOS tape-to-disk loader wrapping a Dragon 32 BASIC program (%d lines, relocated to $%04X, payload offset 0x%X)", len(res.Lines), txttab, basicOff),
		PayloadOffset: basicOff,
		PayloadLength: basicLen,
		RelocLoadAddr: txttab,
		BasicLineCnt:  len(res.Lines),
	}, true
}

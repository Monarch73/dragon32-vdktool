package m6809

import (
	"encoding/binary"
	"testing"
)

func wrapDragonDOSBin(loadAddr, execAddr uint16, payload []byte) []byte {
	out := make([]byte, 0, len(payload)+9)
	out = append(out, 0x55, 0x02)
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], loadAddr)
	out = append(out, b[:]...)
	binary.BigEndian.PutUint16(b[:], uint16(len(payload)))
	out = append(out, b[:]...)
	binary.BigEndian.PutUint16(b[:], execAddr)
	out = append(out, b[:]...)
	out = append(out, 0xAA)
	out = append(out, payload...)
	return out
}

func TestDetectWrapperEmbeddedBASIC(t *testing.T) {
	// Construct a realistic DragonDOS tape-to-disk loader wrapping a 1-line BASIC program:
	//   $0C00..$0C39: dummy stage-1 (58 bytes)
	//   $0C3A..$0C5B: backward relocator copying $0C5C..end -> $1DED..
	//   $0C5C..$0C6F: BASIC launcher setting TXTTAB=$1E01, VARTAB=$1E01+len, JMP $849F
	//   $0C70..end:   tokenized BASIC line "10 PRINT \"HI\""
	basLine := []byte{
		0x1E, 0x0B, 0x00, 0x0A, 0x87, ' ', '"', 'H', 'I', '"', 0x00,
		0x00, 0x00,
	}
	stub := []byte{
		0x8E, 0x1E, 0x01, // LDX #$1E01
		0x9F, 0x19, // STX <$19
		0x8E, 0x1E, byte(0x01 + len(basLine)), // LDX #vartab
		0x9F, 0x1B, // STX <$1B
		0xBD, 0x84, 0x1F, // JSR $841F
		0xBD, 0x83, 0xED, // JSR $83ED
		0x7E, 0x84, 0x9F, // JMP $849F
		0x00, // sentinel at $1E00
	}

	copyLen := uint16(len(stub) + len(basLine))
	srcEnd := uint16(0x0C5C) + copyLen
	dstEnd := uint16(0x1DED) + copyLen

	payload := make([]byte, 0x5C)
	// Stage-2 backward relocator at offset 0x3A
	off := 0x3A
	copy(payload[off:], []byte{0x10, 0xCE, 0x7F, 0x36, 0x1A, 0x50})
	off += 6
	payload[off] = 0x8E
	binary.BigEndian.PutUint16(payload[off+1:off+3], srcEnd)
	payload[off+3] = 0xCE
	binary.BigEndian.PutUint16(payload[off+4:off+6], dstEnd)
	payload[off+6] = 0x10
	payload[off+7] = 0x8E
	binary.BigEndian.PutUint16(payload[off+8:off+10], copyLen)
	copy(payload[off+10:], []byte{
		0xA6, 0x82, 0xA7, 0xC2, // LDA ,-X ; STA ,-U
		0x31, 0x3F, // LEAY -1,Y
		0x26, 0xF8, // BNE -8
		0x1C, 0xAF, // ANDCC #$AF
		0x7E, 0x1D, 0xED, // JMP $1DED
	})

	payload = append(payload, stub...)
	payload = append(payload, basLine...)

	file := wrapDragonDOSBin(0x0C00, 0x0C00, payload)
	info, ok := DetectWrapper(file)
	if !ok {
		t.Fatalf("expected wrapper to be detected")
	}
	if info.Kind != WrapperEmbeddedBASIC {
		t.Fatalf("got kind %v, want WrapperEmbeddedBASIC", info.Kind)
	}
	if info.PayloadOffset != 0x70 {
		t.Errorf("got PayloadOffset=0x%X, want 0x70", info.PayloadOffset)
	}
	if info.RelocLoadAddr != 0x1E01 {
		t.Errorf("got RelocLoadAddr=$%04X, want $1E01", info.RelocLoadAddr)
	}
	if info.BasicLineCnt != 1 {
		t.Errorf("got BasicLineCnt=%d, want 1", info.BasicLineCnt)
	}
}

func TestDetectWrapperRelocatedMachineCode(t *testing.T) {
	gameCode := []byte{0x12, 0x39} // NOP ; RTS
	payload := make([]byte, 0x5C)
	off := 0x40
	payload[off] = 0x8E
	binary.BigEndian.PutUint16(payload[off+1:off+3], 0x0C5C)
	payload[off+3] = 0xCE
	binary.BigEndian.PutUint16(payload[off+4:off+6], 0x0600)
	payload[off+6] = 0x10
	payload[off+7] = 0x8E
	binary.BigEndian.PutUint16(payload[off+8:off+10], uint16(len(gameCode)))
	copy(payload[off+10:], []byte{
		0xA6, 0x80, 0xA7, 0xC0, // LDA ,X+ ; STA ,U+
		0x31, 0x3F, // LEAY -1,Y
		0x26, 0xF8, // BNE -8
		0x1C, 0xAF, // ANDCC #$AF
		0x7E, 0x06, 0x00, // JMP $0600
	})
	payload = append(payload, gameCode...)

	file := wrapDragonDOSBin(0x0C00, 0x0C00, payload)
	info, ok := DetectWrapper(file)
	if !ok {
		t.Fatalf("expected relocated code wrapper to be detected")
	}
	if info.Kind != WrapperRelocatedCode {
		t.Fatalf("got kind %v, want WrapperRelocatedCode", info.Kind)
	}
	if info.PayloadOffset != 0x5C || info.RelocLoadAddr != 0x0600 || info.RelocExecAddr != 0x0600 {
		t.Errorf("unexpected wrapper info: %+v", info)
	}
}

package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildSyntheticWrappedBasicBin() []byte {
	// Tokenized 1-line BASIC program: 10 PRINT "HELLO DRAGON"
	basLine := []byte{
		0x1E, 0x16, 0x00, 0x0A,
		0x87, ' ', '"', 'H', 'E', 'L', 'L', 'O', ' ', 'D', 'R', 'A', 'G', 'O', 'N', '"', 0x00,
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
		0x00,
	}

	copyLen := uint16(len(stub) + len(basLine))
	srcEnd := uint16(0x0C5C) + copyLen
	dstEnd := uint16(0x1DED) + copyLen

	payload := make([]byte, 0x5C)
	// Stage-1 starts with CLR $FF48 (FDC_LATCH) + JMP $0200
	copy(payload[0:], []byte{0x7F, 0xFF, 0x48, 0x7E, 0x02, 0x00})
	// Stage-2 backward relocator at 0x3A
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

	// Wrap in 9-byte DragonDOS BIN header ($0C00 / $0C00)
	file := make([]byte, 0, len(payload)+9)
	file = append(file, 0x55, 0x02, 0x0C, 0x00)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
	file = append(file, lb[:]...)
	file = append(file, 0x0C, 0x00, 0xAA)
	file = append(file, payload...)
	return file
}

func TestDisasmPromptsAndDetokenizesWrappedBASIC(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "SAMPLE.BIN")
	if err := os.WriteFile(binPath, buildSyntheticWrappedBasicBin(), 0o644); err != nil {
		t.Fatalf("write synthetic bin: %v", err)
	}
	outBas := filepath.Join(tmpDir, "SAMPLE.bas.txt")

	// Simulate user answering "y\n" to the wrapper prompt
	var stdout, stderr bytes.Buffer
	err := run([]string{"disasm", binPath, "-o", outBas}, strings.NewReader("y\n"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("run failed: %v\nstderr: %s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Detected wrapper:") || !strings.Contains(stderr.String(), "Detokenize embedded BASIC") {
		t.Errorf("expected wrapper prompt on stderr, got: %s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "wrote 1 BASIC lines") {
		t.Errorf("expected 1 BASIC lines message, got: %s", stdout.String())
	}
	content, err := os.ReadFile(outBas)
	if err != nil {
		t.Fatalf("failed to read detokenized output: %v", err)
	}
	if !strings.Contains(string(content), `10 PRINT "HELLO DRAGON"`) {
		t.Errorf("unexpected detokenized content: %q", string(content))
	}

	// Simulate user answering "n\n" -> falls through to 6809E disassembly
	stdout.Reset()
	stderr.Reset()
	err = run([]string{"disasm", binPath}, strings.NewReader("n\n"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("run (answer n) failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "entry_0C00:") || !strings.Contains(stdout.String(), "FDC_LATCH") {
		t.Errorf("expected 6809E disassembly when user declines detokenization, got:\n%s", stdout.String())
	}
}

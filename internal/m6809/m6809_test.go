package m6809

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestDecodeCoreInstructions(t *testing.T) {
	// Program at $0C00:
	//   0C00: 8E 04 00       LDX   #$0400
	//   0C03: 10 8E 0C 20    LDY   #$0C20
	//   0C07: 34 16          PSHS  A,B,X
	//   0C09: 1F 89          TFR   A,B
	//   0C0B: A6 80          LDA   ,X+
	//   0C0D: A7 A4          STA   ,Y
	//   0C0F: 26 FA          BNE   $0C0B
	//   0C11: 35 96          PULS  A,B,X,PC
	code := []byte{
		0x8E, 0x04, 0x00,
		0x10, 0x8E, 0x0C, 0x20,
		0x34, 0x16,
		0x1F, 0x89,
		0xA6, 0x80,
		0xA7, 0xA4,
		0x26, 0xFA,
		0x35, 0x96,
	}

	type want struct {
		mnemonic string
		operand  string
		length   int
	}
	expected := []want{
		{"LDX", "#$0400", 3},
		{"LDY", "#$0C20", 4},
		{"PSHS", "A,B,X", 2},
		{"TFR", "A,B", 2},
		{"LDA", ",X+", 2},
		{"STA", ",Y", 2},
		{"BNE", "$0C0B", 2},
		{"PULS", "A,B,X,PC", 2},
	}

	off := 0
	for i, w := range expected {
		inst := Decode(code, 0x0C00, off)
		if inst.Illegal {
			t.Fatalf("inst %d at offset %d unexpectedly illegal", i, off)
		}
		if inst.Mnemonic != w.mnemonic || inst.Operand != w.operand || len(inst.Bytes) != w.length {
			t.Errorf("inst %d: got (%s %s, len %d), want (%s %s, len %d)",
				i, inst.Mnemonic, inst.Operand, len(inst.Bytes), w.mnemonic, w.operand, w.length)
		}
		off += len(inst.Bytes)
	}
}

func TestRecursiveDescentSeparatesCodeAndData(t *testing.T) {
	// At $0C00:
	//   0C00: 8D 06          BSR   $0C08          (sub_0C08)
	//   0C02: B6 FF 00       LDA   $FF00          (PIA0_DA)
	//   0C05: 7E 80 06       JMP   $8006          (ROM_POLCAT)
	//   0C08: 8E 0C 0C       LDX   #$0C0C         (data_0C0C)
	//   0C0B: 39             RTS
	//   0C0C: "DRAGON32\x00" (data string, NOT code!)
	payload := []byte{
		0x8D, 0x06,
		0xB6, 0xFF, 0x00,
		0x7E, 0x80, 0x06,
		0x8E, 0x0C, 0x0C,
		0x39,
		'D', 'R', 'A', 'G', 'O', 'N', '3', '2', 0x00,
	}

	// Wrap in 9-byte DragonDOS BIN header
	var file []byte
	file = append(file, 0x55, 0x02, 0x0C, 0x00)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)))
	file = append(file, lenBuf[:]...)
	file = append(file, 0x0C, 0x00, 0xAA)
	file = append(file, payload...)

	a, err := AnalyzeDragonDOS(file, Options{SourceName: "TEST.BIN"})
	if err != nil {
		t.Fatalf("AnalyzeDragonDOS failed: %v", err)
	}
	if a.CodeByteCnt != 12 || a.DataByteCnt != 9 {
		t.Fatalf("got code=%d data=%d, want code=12 data=9", a.CodeByteCnt, a.DataByteCnt)
	}
	if len(a.Subroutines) != 1 || a.Subroutines[0].Addr != 0x0C08 {
		t.Fatalf("expected 1 subroutine at $0C08, got %+v", a.Subroutines)
	}
	if len(a.Strings) != 1 || a.Strings[0].Value != "DRAGON32" {
		t.Fatalf("expected string DRAGON32, got %+v", a.Strings)
	}

	asm := a.FormatASM()
	for _, substr := range []string{"entry_0C00:", "sub_0C08:", "PIA0_DA", "ROM_POLCAT", `FCC   "DRAGON32"`} {
		if !strings.Contains(asm, substr) {
			t.Errorf("expected ASM output to contain %q\n%s", substr, asm)
		}
	}

	js, err := a.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	if !strings.Contains(js, `"DRAGON32"`) || !strings.Contains(js, `"PIA0_DA"`) {
		t.Errorf("unexpected JSON output:\n%s", js)
	}
}

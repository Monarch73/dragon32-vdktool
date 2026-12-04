package basic

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestDetokenizeDragon32AndDragonDOS(t *testing.T) {
	// Line 0: ERROR GOTO 500:FREAD"DISKDATA",FROM1,FOR4;DISK$
	// Line 10: PRINT "HI";CHR$(65):IF A=1 THEN B=2 ELSE B=3 'NOTE
	// Line 20: DATA 1,2,"HELLO":END
	var body []byte
	appendLine := func(lineNum uint16, tokens []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], 0x2401+uint16(len(body)+4+len(tokens)+1))
		binary.BigEndian.PutUint16(hdr[2:4], lineNum)
		body = append(body, hdr[:]...)
		body = append(body, tokens...)
		body = append(body, 0x00)
	}

	appendLine(0, []byte{
		0xDA, ' ', 0x81, 0xBC, '5', '0', '0', ':',
		0xD8, '"', 'D', 'I', 'S', 'K', '"', ',', 0xE5, '1', ',', 0x80, '4', ';', 'D', '$',
	})
	appendLine(10, []byte{
		0x87, ' ', '"', 'H', 'I', '"', ';', 0xFF, 0x91, '(', '6', '5', ')', ':',
		0x85, ' ', 'A', 0xCB, '1', ' ', 0xBF, ' ', 'B', 0xCB, '2', ' ', ':', 0x84, ' ', 'B', 0xCB, '3', ' ', ':', 0x83, 'N', 'O', 'T', 'E',
	})
	appendLine(20, []byte{
		0x86, ' ', '1', ',', '2', ',', '"', 'A', 0x80, '"', ':', 0x8A,
	})
	body = append(body, 0x00, 0x00) // end of program

	// Wrap in 9-byte DragonDOS BASIC header
	var file []byte
	file = append(file, 0x55, 0x01, 0x24, 0x01)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(body)))
	file = append(file, lenBuf[:]...)
	file = append(file, 0x8B, 0x8D, 0xAA)
	file = append(file, body...)

	res, err := Detokenize(file)
	if err != nil {
		t.Fatalf("Detokenize failed: %v", err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", res.Warnings)
	}
	if len(res.Lines) != 3 {
		t.Fatalf("got %d lines, want 3", len(res.Lines))
	}

	wantLines := []string{
		`0 ERROR GOTO500:FREAD"DISK",FROM1,FOR4;D$`,
		`10 PRINT "HI";CHR$(65):IF A=1 THEN B=2 ELSE B=3 'NOTE`,
		`20 DATA 1,2,"A\x80":END`,
	}
	gotLines := strings.Split(strings.TrimRight(res.SourceText, "\n"), "\n")
	for i, want := range wantLines {
		if gotLines[i] != want {
			t.Errorf("line %d:\n got: %q\nwant: %q", i, gotLines[i], want)
		}
	}
}

func TestDetokenizeASCIIBasic(t *testing.T) {
	src := "10 PRINT \"HELLO\"\r\n20 END\r\n"
	res, err := Detokenize([]byte(src))
	if err != nil {
		t.Fatalf("Detokenize ASCII failed: %v", err)
	}
	if !res.IsASCII {
		t.Fatalf("expected IsASCII=true")
	}
	if res.SourceText != "10 PRINT \"HELLO\"\n20 END\n" {
		t.Fatalf("unexpected text: %q", res.SourceText)
	}
}

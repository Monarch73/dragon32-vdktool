// Package basic detokenizes Dragon 32 / Dragon 64 / DragonDOS BASIC programs
// into readable plain-text BASIC source listings.
package basic

import (
	"encoding/binary"
	"fmt"
	"strings"

	"vdktool/internal/dragondos"
)

// Primary command/operator tokens (0x80..0xE7) for Dragon 32 ROM + DragonDOS.
var primaryTokens = map[byte]string{
	// Dragon 32 Extended Color BASIC commands & keywords (0x80..0xCD)
	0x80: "FOR",
	0x81: "GO",
	0x82: "REM",
	0x83: "'",
	0x84: "ELSE",
	0x85: "IF",
	0x86: "DATA",
	0x87: "PRINT",
	0x88: "ON",
	0x89: "INPUT",
	0x8A: "END",
	0x8B: "NEXT",
	0x8C: "DIM",
	0x8D: "READ",
	0x8E: "LET",
	0x8F: "RUN",
	0x90: "RESTORE",
	0x91: "RETURN",
	0x92: "STOP",
	0x93: "POKE",
	0x94: "CONT",
	0x95: "LIST",
	0x96: "CLEAR",
	0x97: "NEW",
	0x98: "DEF",
	0x99: "CLOAD",
	0x9A: "CSAVE",
	0x9B: "OPEN",
	0x9C: "CLOSE",
	0x9D: "LLIST",
	0x9E: "SET",
	0x9F: "RESET",
	0xA0: "CLS",
	0xA1: "MOTOR",
	0xA2: "SOUND",
	0xA3: "AUDIO",
	0xA4: "EXEC",
	0xA5: "SKIPF",
	0xA6: "DEL",
	0xA7: "EDIT",
	0xA8: "TRON",
	0xA9: "TROFF",
	0xAA: "LINE",
	0xAB: "PCLS",
	0xAC: "PSET",
	0xAD: "PRESET",
	0xAE: "SCREEN",
	0xAF: "PCLEAR",
	0xB0: "COLOR",
	0xB1: "CIRCLE",
	0xB2: "PAINT",
	0xB3: "GET",
	0xB4: "PUT",
	0xB5: "DRAW",
	0xB6: "PCOPY",
	0xB7: "PMODE",
	0xB8: "PLAY",
	0xB9: "DLOAD",
	0xBA: "RENUM",
	0xBB: "TAB(",
	0xBC: "TO",
	0xBD: "SUB",
	0xBE: "FN",
	0xBF: "THEN",
	0xC0: "NOT",
	0xC1: "STEP",
	0xC2: "OFF",
	0xC3: "+",
	0xC4: "-",
	0xC5: "*",
	0xC6: "/",
	0xC7: "^",
	0xC8: "AND",
	0xC9: "OR",
	0xCA: ">",
	0xCB: "=",
	0xCC: "<",
	0xCD: "USING",

	// DragonDOS extension command tokens (0xCE..0xE7)
	0xCE: "AUTO",
	0xCF: "BACKUP",
	0xD0: "BEEP",
	0xD1: "BOOT",
	0xD2: "CHAIN",
	0xD3: "COPY",
	0xD4: "CREATE",
	0xD5: "DIR",
	0xD6: "DRIVE",
	0xD7: "DSKINIT",
	0xD8: "FREAD",
	0xD9: "FWRITE",
	0xDA: "ERROR",
	0xDB: "KILL",
	0xDC: "LOAD",
	0xDD: "MERGE",
	0xDE: "PROTECT",
	0xDF: "WAIT",
	0xE0: "RENAME",
	0xE1: "SAVE",
	0xE2: "SREAD",
	0xE3: "SWRITE",
	0xE4: "VERIFY",
	0xE5: "FROM",
	0xE6: "FLREAD",
	0xE7: "SWAP",
}

// Secondary function tokens prefixed with 0xFF (0xFF 0x80..0xFF 0xA8).
var functionTokens = map[byte]string{
	// Dragon 32 Extended Color BASIC functions (0xFF 0x80..0xFF 0xA1)
	0x80: "SGN",
	0x81: "INT",
	0x82: "ABS",
	0x83: "POS",
	0x84: "RND",
	0x85: "SQR",
	0x86: "LOG",
	0x87: "EXP",
	0x88: "SIN",
	0x89: "COS",
	0x8A: "TAN",
	0x8B: "ATN",
	0x8C: "PEEK",
	0x8D: "LEN",
	0x8E: "STR$",
	0x8F: "VAL",
	0x90: "ASC",
	0x91: "CHR$",
	0x92: "EOF",
	0x93: "JOYSTK",
	0x94: "FIX",
	0x95: "HEX$",
	0x96: "LEFT$",
	0x97: "RIGHT$",
	0x98: "MID$",
	0x99: "POINT",
	0x9A: "INKEY$",
	0x9B: "MEM",
	0x9C: "VARPTR",
	0x9D: "INSTR",
	0x9E: "TIMER",
	0x9F: "PPOINT",
	0xA0: "STRING$",
	0xA1: "USR",

	// DragonDOS extension functions (0xFF 0xA2..0xFF 0xA8)
	0xA2: "LOF",
	0xA3: "FREE",
	0xA4: "ERL",
	0xA5: "ERR",
	0xA6: "HIMEM",
	0xA7: "LOC",
	0xA8: "FRES",
}

// Line represents a single detokenized BASIC line.
type Line struct {
	Number uint16
	Text   string
}

// Result holds the detokenized BASIC program and metadata.
type Result struct {
	Lines      []Line
	IsASCII    bool
	LoadAddr   uint16
	ExecAddr   uint16
	HasHeader  bool
	Warnings   []string
	SourceText string
}

// Detokenize converts a Dragon 32 / DragonDOS BASIC file (with or without its
// 9-byte DragonDOS $55..$AA header) into readable BASIC source text.
func Detokenize(data []byte) (*Result, error) {
	res := &Result{}
	payload := data

	if hdr, ok := dragondos.ParseFileHeader(data); ok {
		if hdr.Type != dragondos.FileTypeBASIC {
			return nil, fmt.Errorf("file has DragonDOS type %s, not BASIC", hdr.Type)
		}
		res.HasHeader = true
		res.LoadAddr = hdr.LoadAddress
		res.ExecAddr = hdr.ExecAddress
		payload = data[dragondos.DragonDOSHeaderLength:]
		if int(hdr.Length) <= len(payload) {
			payload = payload[:hdr.Length]
		}
	} else if looksLikeASCIIBasic(data) {
		// Handle plain ASCII BASIC files (saved with SAVE "NAME",A).
		res.IsASCII = true
		text := strings.ReplaceAll(string(data), "\r\n", "\n")
		text = strings.ReplaceAll(text, "\r", "\n")
		res.SourceText = text
		return res, nil
	}

	if len(payload) < 2 {
		return nil, fmt.Errorf("BASIC payload too short (%d bytes)", len(payload))
	}

	var sb strings.Builder
	pos := 0
	for pos+2 <= len(payload) {
		nextPtr := binary.BigEndian.Uint16(payload[pos : pos+2])
		if nextPtr == 0 {
			break
		}
		if pos+4 > len(payload) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("truncated line header at offset 0x%X", pos))
			break
		}
		lineNum := binary.BigEndian.Uint16(payload[pos+2 : pos+4])
		pos += 4

		// Find null terminator for this line.
		end := pos
		for end < len(payload) && payload[end] != 0x00 {
			end++
		}
		if end >= len(payload) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("line %d missing null terminator", lineNum))
		}

		lineText, lineWarnings := decodeLine(payload[pos:end], lineNum)
		res.Warnings = append(res.Warnings, lineWarnings...)
		res.Lines = append(res.Lines, Line{Number: lineNum, Text: lineText})
		fmt.Fprintf(&sb, "%d %s\n", lineNum, lineText)

		if end < len(payload) {
			pos = end + 1 // skip 0x00 terminator
		} else {
			pos = end
		}
	}

	if len(res.Lines) == 0 {
		return nil, fmt.Errorf("no tokenized BASIC lines found")
	}

	res.SourceText = sb.String()
	return res, nil
}

func decodeLine(raw []byte, lineNum uint16) (string, []string) {
	var b strings.Builder
	var warnings []string

	inQuote := false
	inRem := false
	inData := false

	for i := 0; i < len(raw); i++ {
		c := raw[i]

		if inRem {
			writeLiteralChar(&b, c)
			continue
		}

		if inQuote {
			if c == '"' {
				inQuote = false
				b.WriteByte('"')
			} else {
				writeLiteralChar(&b, c)
			}
			continue
		}

		if inData {
			if c == '"' {
				inQuote = true
				b.WriteByte('"')
			} else if c == ':' {
				inData = false
				b.WriteByte(':')
			} else {
				writeLiteralChar(&b, c)
			}
			continue
		}

		// Suppress Microsoft BASIC's hidden ':' before apostrophe REM (0x83) and ELSE (0x84).
		if c == ':' && i+1 < len(raw) && (raw[i+1] == 0x83 || raw[i+1] == 0x84) {
			continue
		}

		if c == '"' {
			inQuote = true
			b.WriteByte('"')
			continue
		}

		if c == 0xFF {
			if i+1 >= len(raw) {
				warnings = append(warnings, fmt.Sprintf("line %d: dangling 0xFF prefix", lineNum))
				fmt.Fprintf(&b, "<$FF>")
				break
			}
			i++
			fn := raw[i]
			if kw, ok := functionTokens[fn]; ok {
				b.WriteString(kw)
			} else {
				warnings = append(warnings, fmt.Sprintf("line %d: unknown function token $FF $%02X", lineNum, fn))
				fmt.Fprintf(&b, "<$FF$%02X>", fn)
			}
			continue
		}

		if c >= 0x80 {
			if kw, ok := primaryTokens[c]; ok {
				b.WriteString(kw)
				switch c {
				case 0x82, 0x83: // REM or '
					inRem = true
				case 0x86: // DATA
					inData = true
				}
			} else {
				warnings = append(warnings, fmt.Sprintf("line %d: unknown token $%02X", lineNum, c))
				fmt.Fprintf(&b, "<$%02X>", c)
			}
			continue
		}

		writeLiteralChar(&b, c)
	}

	return b.String(), warnings
}

func writeLiteralChar(b *strings.Builder, c byte) {
	if c >= 0x20 && c <= 0x7E {
		b.WriteByte(c)
	} else {
		fmt.Fprintf(b, "\\x%02X", c)
	}
}

func looksLikeASCIIBasic(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	// ASCII BASIC starts with a line number digit and contains only printable ASCII / CR / LF / TAB.
	if data[0] < '0' || data[0] > '9' {
		return false
	}
	for _, c := range data {
		if c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c <= 0x7E) {
			continue
		}
		return false
	}
	return true
}

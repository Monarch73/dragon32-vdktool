// Package m6809 decodes and analyzes Motorola MC6809E machine code for the
// Dragon 32/64 into structured, annotated assembly suitable for both humans
// and AI agents.
package m6809

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// AddrMode identifies a Motorola 6809 addressing mode.
type AddrMode int

const (
	ModeIllegal AddrMode = iota
	ModeInherent
	ModeImmediate
	ModeWordImmediate
	ModeDirect
	ModeExtended
	ModeIndexed
	ModeRelative
	ModeLongRelative
	ModeStackS
	ModeStackU
	ModeRegister
)

// FlowKind describes how an instruction affects control flow.
type FlowKind int

const (
	FlowNormal FlowKind = iota
	FlowBranch          // conditional branch (target + fallthrough)
	FlowJump            // unconditional jump (target only, no fallthrough)
	FlowCall            // subroutine call (target + fallthrough)
	FlowReturn          // RTS, RTI, PULS/PULU ...,PC (no fallthrough)
	FlowIndirectJump    // JMP/JSR via register/indexed without known static target
	FlowSWI             // SWI/SWI2/SWI3
)

type opcodeDef struct {
	mnemonic string
	mode     AddrMode
}

// DecodedInst holds a single decoded MC6809E instruction.
type DecodedInst struct {
	Addr         uint16
	Bytes        []byte
	Mnemonic     string
	Operand      string
	Mode         AddrMode
	Flow         FlowKind
	HasTarget    bool
	TargetAddr   uint16
	IsIndirect   bool // true for [addr] or [addr,PCR]
	HasMemRef    bool
	MemRefAddr   uint16
	Illegal      bool
	PullsPC      bool
	IndexedValid bool
}

var (
	tfrRegs = [16]string{
		"D", "X", "Y", "U", "S", "PC", "?", "?",
		"A", "B", "CC", "DP", "?", "?", "?", "?",
	}
	idxRegs = [4]string{"X", "Y", "U", "S"}
)

// Official MC6809 Page 0 instruction table (0x00..0xFF).
// Cross-checked against XRoar's src/mc6809/mc6809_trace.c.
var page0 = [256]opcodeDef{
	// 0x00 - 0x0F
	0x00: {"NEG", ModeDirect},
	0x03: {"COM", ModeDirect},
	0x04: {"LSR", ModeDirect},
	0x06: {"ROR", ModeDirect},
	0x07: {"ASR", ModeDirect},
	0x08: {"LSL", ModeDirect},
	0x09: {"ROL", ModeDirect},
	0x0A: {"DEC", ModeDirect},
	0x0C: {"INC", ModeDirect},
	0x0D: {"TST", ModeDirect},
	0x0E: {"JMP", ModeDirect},
	0x0F: {"CLR", ModeDirect},

	// 0x10 - 0x1F (0x10 and 0x11 are page prefixes handled in Decode)
	0x12: {"NOP", ModeInherent},
	0x13: {"SYNC", ModeInherent},
	0x16: {"LBRA", ModeLongRelative},
	0x17: {"LBSR", ModeLongRelative},
	0x19: {"DAA", ModeInherent},
	0x1A: {"ORCC", ModeImmediate},
	0x1C: {"ANDCC", ModeImmediate},
	0x1D: {"SEX", ModeInherent},
	0x1E: {"EXG", ModeRegister},
	0x1F: {"TFR", ModeRegister},

	// 0x20 - 0x2F
	0x20: {"BRA", ModeRelative},
	0x21: {"BRN", ModeRelative},
	0x22: {"BHI", ModeRelative},
	0x23: {"BLS", ModeRelative},
	0x24: {"BCC", ModeRelative},
	0x25: {"BCS", ModeRelative},
	0x26: {"BNE", ModeRelative},
	0x27: {"BEQ", ModeRelative},
	0x28: {"BVC", ModeRelative},
	0x29: {"BVS", ModeRelative},
	0x2A: {"BPL", ModeRelative},
	0x2B: {"BMI", ModeRelative},
	0x2C: {"BGE", ModeRelative},
	0x2D: {"BLT", ModeRelative},
	0x2E: {"BGT", ModeRelative},
	0x2F: {"BLE", ModeRelative},

	// 0x30 - 0x3F
	0x30: {"LEAX", ModeIndexed},
	0x31: {"LEAY", ModeIndexed},
	0x32: {"LEAS", ModeIndexed},
	0x33: {"LEAU", ModeIndexed},
	0x34: {"PSHS", ModeStackS},
	0x35: {"PULS", ModeStackS},
	0x36: {"PSHU", ModeStackU},
	0x37: {"PULU", ModeStackU},
	0x39: {"RTS", ModeInherent},
	0x3A: {"ABX", ModeInherent},
	0x3B: {"RTI", ModeInherent},
	0x3C: {"CWAI", ModeImmediate},
	0x3D: {"MUL", ModeInherent},
	0x3F: {"SWI", ModeInherent},

	// 0x40 - 0x4F
	0x40: {"NEGA", ModeInherent},
	0x43: {"COMA", ModeInherent},
	0x44: {"LSRA", ModeInherent},
	0x46: {"RORA", ModeInherent},
	0x47: {"ASRA", ModeInherent},
	0x48: {"LSLA", ModeInherent},
	0x49: {"ROLA", ModeInherent},
	0x4A: {"DECA", ModeInherent},
	0x4C: {"INCA", ModeInherent},
	0x4D: {"TSTA", ModeInherent},
	0x4F: {"CLRA", ModeInherent},

	// 0x50 - 0x5F
	0x50: {"NEGB", ModeInherent},
	0x53: {"COMB", ModeInherent},
	0x54: {"LSRB", ModeInherent},
	0x56: {"RORB", ModeInherent},
	0x57: {"ASRB", ModeInherent},
	0x58: {"LSLB", ModeInherent},
	0x59: {"ROLB", ModeInherent},
	0x5A: {"DECB", ModeInherent},
	0x5C: {"INCB", ModeInherent},
	0x5D: {"TSTB", ModeInherent},
	0x5F: {"CLRB", ModeInherent},

	// 0x60 - 0x6F
	0x60: {"NEG", ModeIndexed},
	0x63: {"COM", ModeIndexed},
	0x64: {"LSR", ModeIndexed},
	0x66: {"ROR", ModeIndexed},
	0x67: {"ASR", ModeIndexed},
	0x68: {"LSL", ModeIndexed},
	0x69: {"ROL", ModeIndexed},
	0x6A: {"DEC", ModeIndexed},
	0x6C: {"INC", ModeIndexed},
	0x6D: {"TST", ModeIndexed},
	0x6E: {"JMP", ModeIndexed},
	0x6F: {"CLR", ModeIndexed},

	// 0x70 - 0x7F
	0x70: {"NEG", ModeExtended},
	0x73: {"COM", ModeExtended},
	0x74: {"LSR", ModeExtended},
	0x76: {"ROR", ModeExtended},
	0x77: {"ASR", ModeExtended},
	0x78: {"LSL", ModeExtended},
	0x79: {"ROL", ModeExtended},
	0x7A: {"DEC", ModeExtended},
	0x7C: {"INC", ModeExtended},
	0x7D: {"TST", ModeExtended},
	0x7E: {"JMP", ModeExtended},
	0x7F: {"CLR", ModeExtended},

	// 0x80 - 0x8F
	0x80: {"SUBA", ModeImmediate},
	0x81: {"CMPA", ModeImmediate},
	0x82: {"SBCA", ModeImmediate},
	0x83: {"SUBD", ModeWordImmediate},
	0x84: {"ANDA", ModeImmediate},
	0x85: {"BITA", ModeImmediate},
	0x86: {"LDA", ModeImmediate},
	0x88: {"EORA", ModeImmediate},
	0x89: {"ADCA", ModeImmediate},
	0x8A: {"ORA", ModeImmediate},
	0x8B: {"ADDA", ModeImmediate},
	0x8C: {"CMPX", ModeWordImmediate},
	0x8D: {"BSR", ModeRelative},
	0x8E: {"LDX", ModeWordImmediate},

	// 0x90 - 0x9F
	0x90: {"SUBA", ModeDirect},
	0x91: {"CMPA", ModeDirect},
	0x92: {"SBCA", ModeDirect},
	0x93: {"SUBD", ModeDirect},
	0x94: {"ANDA", ModeDirect},
	0x95: {"BITA", ModeDirect},
	0x96: {"LDA", ModeDirect},
	0x97: {"STA", ModeDirect},
	0x98: {"EORA", ModeDirect},
	0x99: {"ADCA", ModeDirect},
	0x9A: {"ORA", ModeDirect},
	0x9B: {"ADDA", ModeDirect},
	0x9C: {"CMPX", ModeDirect},
	0x9D: {"JSR", ModeDirect},
	0x9E: {"LDX", ModeDirect},
	0x9F: {"STX", ModeDirect},

	// 0xA0 - 0xAF
	0xA0: {"SUBA", ModeIndexed},
	0xA1: {"CMPA", ModeIndexed},
	0xA2: {"SBCA", ModeIndexed},
	0xA3: {"SUBD", ModeIndexed},
	0xA4: {"ANDA", ModeIndexed},
	0xA5: {"BITA", ModeIndexed},
	0xA6: {"LDA", ModeIndexed},
	0xA7: {"STA", ModeIndexed},
	0xA8: {"EORA", ModeIndexed},
	0xA9: {"ADCA", ModeIndexed},
	0xAA: {"ORA", ModeIndexed},
	0xAB: {"ADDA", ModeIndexed},
	0xAC: {"CMPX", ModeIndexed},
	0xAD: {"JSR", ModeIndexed},
	0xAE: {"LDX", ModeIndexed},
	0xAF: {"STX", ModeIndexed},

	// 0xB0 - 0xBF
	0xB0: {"SUBA", ModeExtended},
	0xB1: {"CMPA", ModeExtended},
	0xB2: {"SBCA", ModeExtended},
	0xB3: {"SUBD", ModeExtended},
	0xB4: {"ANDA", ModeExtended},
	0xB5: {"BITA", ModeExtended},
	0xB6: {"LDA", ModeExtended},
	0xB7: {"STA", ModeExtended},
	0xB8: {"EORA", ModeExtended},
	0xB9: {"ADCA", ModeExtended},
	0xBA: {"ORA", ModeExtended},
	0xBB: {"ADDA", ModeExtended},
	0xBC: {"CMPX", ModeExtended},
	0xBD: {"JSR", ModeExtended},
	0xBE: {"LDX", ModeExtended},
	0xBF: {"STX", ModeExtended},

	// 0xC0 - 0xCF
	0xC0: {"SUBB", ModeImmediate},
	0xC1: {"CMPB", ModeImmediate},
	0xC2: {"SBCB", ModeImmediate},
	0xC3: {"ADDD", ModeWordImmediate},
	0xC4: {"ANDB", ModeImmediate},
	0xC5: {"BITB", ModeImmediate},
	0xC6: {"LDB", ModeImmediate},
	0xC8: {"EORB", ModeImmediate},
	0xC9: {"ADCB", ModeImmediate},
	0xCA: {"ORB", ModeImmediate},
	0xCB: {"ADDB", ModeImmediate},
	0xCC: {"LDD", ModeWordImmediate},
	0xCE: {"LDU", ModeWordImmediate},

	// 0xD0 - 0xDF
	0xD0: {"SUBB", ModeDirect},
	0xD1: {"CMPB", ModeDirect},
	0xD2: {"SBCB", ModeDirect},
	0xD3: {"ADDD", ModeDirect},
	0xD4: {"ANDB", ModeDirect},
	0xD5: {"BITB", ModeDirect},
	0xD6: {"LDB", ModeDirect},
	0xD7: {"STB", ModeDirect},
	0xD8: {"EORB", ModeDirect},
	0xD9: {"ADCB", ModeDirect},
	0xDA: {"ORB", ModeDirect},
	0xDB: {"ADDB", ModeDirect},
	0xDC: {"LDD", ModeDirect},
	0xDD: {"STD", ModeDirect},
	0xDE: {"LDU", ModeDirect},
	0xDF: {"STU", ModeDirect},

	// 0xE0 - 0xEF
	0xE0: {"SUBB", ModeIndexed},
	0xE1: {"CMPB", ModeIndexed},
	0xE2: {"SBCB", ModeIndexed},
	0xE3: {"ADDD", ModeIndexed},
	0xE4: {"ANDB", ModeIndexed},
	0xE5: {"BITB", ModeIndexed},
	0xE6: {"LDB", ModeIndexed},
	0xE7: {"STB", ModeIndexed},
	0xE8: {"EORB", ModeIndexed},
	0xE9: {"ADCB", ModeIndexed},
	0xEA: {"ORB", ModeIndexed},
	0xEB: {"ADDB", ModeIndexed},
	0xEC: {"LDD", ModeIndexed},
	0xED: {"STD", ModeIndexed},
	0xEE: {"LDU", ModeIndexed},
	0xEF: {"STU", ModeIndexed},

	// 0xF0 - 0xFF
	0xF0: {"SUBB", ModeExtended},
	0xF1: {"CMPB", ModeExtended},
	0xF2: {"SBCB", ModeExtended},
	0xF3: {"ADDD", ModeExtended},
	0xF4: {"ANDB", ModeExtended},
	0xF5: {"BITB", ModeExtended},
	0xF6: {"LDB", ModeExtended},
	0xF7: {"STB", ModeExtended},
	0xF8: {"EORB", ModeExtended},
	0xF9: {"ADCB", ModeExtended},
	0xFA: {"ORB", ModeExtended},
	0xFB: {"ADDB", ModeExtended},
	0xFC: {"LDD", ModeExtended},
	0xFD: {"STD", ModeExtended},
	0xFE: {"LDU", ModeExtended},
	0xFF: {"STU", ModeExtended},
}

// Official MC6809 Page 1 instruction table (0x10 prefix).
var page1 = [256]opcodeDef{
	0x21: {"LBRN", ModeLongRelative},
	0x22: {"LBHI", ModeLongRelative},
	0x23: {"LBLS", ModeLongRelative},
	0x24: {"LBCC", ModeLongRelative},
	0x25: {"LBCS", ModeLongRelative},
	0x26: {"LBNE", ModeLongRelative},
	0x27: {"LBEQ", ModeLongRelative},
	0x28: {"LBVC", ModeLongRelative},
	0x29: {"LBVS", ModeLongRelative},
	0x2A: {"LBPL", ModeLongRelative},
	0x2B: {"LBMI", ModeLongRelative},
	0x2C: {"LBGE", ModeLongRelative},
	0x2D: {"LBLT", ModeLongRelative},
	0x2E: {"LBGT", ModeLongRelative},
	0x2F: {"LBLE", ModeLongRelative},

	0x3F: {"SWI2", ModeInherent},

	0x83: {"CMPD", ModeWordImmediate},
	0x8C: {"CMPY", ModeWordImmediate},
	0x8E: {"LDY", ModeWordImmediate},

	0x93: {"CMPD", ModeDirect},
	0x9C: {"CMPY", ModeDirect},
	0x9E: {"LDY", ModeDirect},
	0x9F: {"STY", ModeDirect},

	0xA3: {"CMPD", ModeIndexed},
	0xAC: {"CMPY", ModeIndexed},
	0xAE: {"LDY", ModeIndexed},
	0xAF: {"STY", ModeIndexed},

	0xB3: {"CMPD", ModeExtended},
	0xBC: {"CMPY", ModeExtended},
	0xBE: {"LDY", ModeExtended},
	0xBF: {"STY", ModeExtended},

	0xCE: {"LDS", ModeWordImmediate},
	0xDE: {"LDS", ModeDirect},
	0xDF: {"STS", ModeDirect},
	0xEE: {"LDS", ModeIndexed},
	0xEF: {"STS", ModeIndexed},
	0xFE: {"LDS", ModeExtended},
	0xFF: {"STS", ModeExtended},
}

// Official MC6809 Page 2 instruction table (0x11 prefix).
var page2 = [256]opcodeDef{
	0x3F: {"SWI3", ModeInherent},
	0x83: {"CMPU", ModeWordImmediate},
	0x8C: {"CMPS", ModeWordImmediate},
	0x93: {"CMPU", ModeDirect},
	0x9C: {"CMPS", ModeDirect},
	0xA3: {"CMPU", ModeIndexed},
	0xAC: {"CMPS", ModeIndexed},
	0xB3: {"CMPU", ModeExtended},
	0xBC: {"CMPS", ModeExtended},
}

// Decode decodes a single MC6809E instruction starting at offset idx inside data,
// where data[0] is loaded at loadAddr.
func Decode(data []byte, loadAddr uint16, idx int) DecodedInst {
	pc := uint16(int(loadAddr) + idx)
	if idx < 0 || idx >= len(data) {
		return DecodedInst{Addr: pc, Illegal: true}
	}

	makeIllegal := func() DecodedInst {
		return DecodedInst{
			Addr:     pc,
			Bytes:    []byte{data[idx]},
			Mnemonic: "FCB",
			Operand:  fmt.Sprintf("$%02X", data[idx]),
			Mode:     ModeIllegal,
			Illegal:  true,
		}
	}

	pos := idx
	var def opcodeDef
	first := data[pos]
	pos++

	switch first {
	case 0x10:
		if pos >= len(data) {
			return makeIllegal()
		}
		def = page1[data[pos]]
		pos++
	case 0x11:
		if pos >= len(data) {
			return makeIllegal()
		}
		def = page2[data[pos]]
		pos++
	default:
		def = page0[first]
	}

	if def.mnemonic == "" || def.mode == ModeIllegal {
		return makeIllegal()
	}

	inst := DecodedInst{
		Addr:     pc,
		Mnemonic: def.mnemonic,
		Mode:     def.mode,
	}

	need := func(n int) bool {
		return pos+n <= len(data)
	}

	switch def.mode {
	case ModeInherent:
		// no operand bytes

	case ModeImmediate:
		if !need(1) {
			return makeIllegal()
		}
		v := data[pos]
		pos++
		inst.Operand = fmt.Sprintf("#$%02X", v)

	case ModeWordImmediate:
		if !need(2) {
			return makeIllegal()
		}
		v := binary.BigEndian.Uint16(data[pos : pos+2])
		pos += 2
		inst.Operand = fmt.Sprintf("#$%04X", v)
		if def.mnemonic == "LDX" || def.mnemonic == "LDY" || def.mnemonic == "LDU" || def.mnemonic == "LDS" {
			inst.HasMemRef = true
			inst.MemRefAddr = v
		}

	case ModeDirect:
		if !need(1) {
			return makeIllegal()
		}
		v := data[pos]
		pos++
		inst.Operand = fmt.Sprintf("<$%02X", v)

	case ModeExtended:
		if !need(2) {
			return makeIllegal()
		}
		v := binary.BigEndian.Uint16(data[pos : pos+2])
		pos += 2
		inst.Operand = fmt.Sprintf("$%04X", v)
		inst.HasMemRef = true
		inst.MemRefAddr = v
		if def.mnemonic == "JMP" || def.mnemonic == "JSR" {
			inst.HasTarget = true
			inst.TargetAddr = v
		}

	case ModeRelative:
		if !need(1) {
			return makeIllegal()
		}
		rel := int8(data[pos])
		pos++
		target := uint16(int(pc) + (pos - idx) + int(rel))
		inst.Operand = fmt.Sprintf("$%04X", target)
		inst.HasTarget = true
		inst.TargetAddr = target

	case ModeLongRelative:
		if !need(2) {
			return makeIllegal()
		}
		rel := int16(binary.BigEndian.Uint16(data[pos : pos+2]))
		pos += 2
		target := uint16(int(pc) + (pos - idx) + int(rel))
		inst.Operand = fmt.Sprintf("$%04X", target)
		inst.HasTarget = true
		inst.TargetAddr = target

	case ModeStackS, ModeStackU:
		if !need(1) {
			return makeIllegal()
		}
		mask := data[pos]
		pos++
		reg6 := "U"
		if def.mode == ModeStackU {
			reg6 = "S"
		}
		inst.Operand = formatStackMask(mask, reg6)
		if (def.mnemonic == "PULS" || def.mnemonic == "PULU") && (mask&0x80) != 0 {
			inst.PullsPC = true
		}

	case ModeRegister:
		if !need(1) {
			return makeIllegal()
		}
		pb := data[pos]
		pos++
		src := tfrRegs[(pb>>4)&0x0F]
		dst := tfrRegs[pb&0x0F]
		if src == "?" || dst == "?" {
			return makeIllegal()
		}
		inst.Operand = fmt.Sprintf("%s,%s", src, dst)

	case ModeIndexed:
		if !need(1) {
			return makeIllegal()
		}
		pb := data[pos]
		pos++
		reg := idxRegs[(pb>>5)&0x03]
		if (pb & 0x80) == 0 {
			off := int(pb&0x0F) - int(pb&0x10) // 5-bit signed offset (-16..+15)
			inst.Operand = fmt.Sprintf("%d,%s", off, reg)
			inst.IndexedValid = true
		} else {
			indirect := (pb & 0x10) != 0
			mode := pb & 0x0F
			pre, post := "", ""
			if indirect {
				pre, post = "[", "]"
			}
			switch mode {
			case 0x00: // ,R+ (indirect illegal on 6809)
				if indirect {
					return makeIllegal()
				}
				inst.Operand = fmt.Sprintf(",%s+", reg)
			case 0x01: // ,R++
				inst.Operand = fmt.Sprintf("%s,%s++%s", pre, reg, post)
			case 0x02: // ,-R (indirect illegal on 6809)
				if indirect {
					return makeIllegal()
				}
				inst.Operand = fmt.Sprintf(",-%s", reg)
			case 0x03: // ,--R
				inst.Operand = fmt.Sprintf("%s,--%s%s", pre, reg, post)
			case 0x04: // ,R
				inst.Operand = fmt.Sprintf("%s,%s%s", pre, reg, post)
			case 0x05: // B,R
				inst.Operand = fmt.Sprintf("%sB,%s%s", pre, reg, post)
			case 0x06: // A,R
				inst.Operand = fmt.Sprintf("%sA,%s%s", pre, reg, post)
			case 0x08: // 8-bit offset,R
				if !need(1) {
					return makeIllegal()
				}
				off := int8(data[pos])
				pos++
				if off < 0 {
					inst.Operand = fmt.Sprintf("%s-$%02X,%s%s", pre, -int(off), reg, post)
				} else {
					inst.Operand = fmt.Sprintf("%s$%02X,%s%s", pre, int(off), reg, post)
				}
			case 0x09: // 16-bit offset,R
				if !need(2) {
					return makeIllegal()
				}
				off := binary.BigEndian.Uint16(data[pos : pos+2])
				pos += 2
				inst.Operand = fmt.Sprintf("%s$%04X,%s%s", pre, off, reg, post)
			case 0x0B: // D,R
				inst.Operand = fmt.Sprintf("%sD,%s%s", pre, reg, post)
			case 0x0C: // 8-bit PCR
				if !need(1) {
					return makeIllegal()
				}
				rel := int8(data[pos])
				pos++
				target := uint16(int(pc) + (pos - idx) + int(rel))
				inst.Operand = fmt.Sprintf("%s$%04X,PCR%s", pre, target, post)
				inst.HasMemRef = true
				inst.MemRefAddr = target
				inst.IsIndirect = indirect
				if !indirect && (def.mnemonic == "JMP" || def.mnemonic == "JSR") {
					inst.HasTarget = true
					inst.TargetAddr = target
				}
			case 0x0D: // 16-bit PCR
				if !need(2) {
					return makeIllegal()
				}
				rel := int16(binary.BigEndian.Uint16(data[pos : pos+2]))
				pos += 2
				target := uint16(int(pc) + (pos - idx) + int(rel))
				inst.Operand = fmt.Sprintf("%s$%04X,PCR%s", pre, target, post)
				inst.HasMemRef = true
				inst.MemRefAddr = target
				inst.IsIndirect = indirect
				if !indirect && (def.mnemonic == "JMP" || def.mnemonic == "JSR") {
					inst.HasTarget = true
					inst.TargetAddr = target
				}
			case 0x0F: // Extended indirect [$xxxx] (only valid when indirect bit is set)
				if !indirect || !need(2) {
					return makeIllegal()
				}
				addr := binary.BigEndian.Uint16(data[pos : pos+2])
				pos += 2
				inst.Operand = fmt.Sprintf("[$%04X]", addr)
				inst.HasMemRef = true
				inst.MemRefAddr = addr
				inst.IsIndirect = true
			default:
				return makeIllegal()
			}
			inst.IndexedValid = true
		}
	}

	inst.Bytes = make([]byte, pos-idx)
	copy(inst.Bytes, data[idx:pos])
	inst.Flow = classifyFlow(&inst)
	return inst
}

func classifyFlow(inst *DecodedInst) FlowKind {
	switch inst.Mnemonic {
	case "RTS", "RTI":
		return FlowReturn
	case "PULS", "PULU":
		if inst.PullsPC {
			return FlowReturn
		}
	case "BRA", "LBRA":
		return FlowJump
	case "BSR", "LBSR":
		return FlowCall
	case "JMP":
		if inst.HasTarget {
			return FlowJump
		}
		return FlowIndirectJump
	case "JSR":
		if inst.HasTarget {
			return FlowCall
		}
		return FlowNormal // JSR through register/pointer returns to next instruction
	case "SWI", "SWI2", "SWI3":
		return FlowSWI
	case "BRN", "LBRN":
		return FlowNormal // Branch Never
	}
	if inst.Mode == ModeRelative || inst.Mode == ModeLongRelative {
		return FlowBranch
	}
	return FlowNormal
}

func formatStackMask(mask uint8, reg6 string) string {
	names := [8]string{"CC", "A", "B", "DP", "X", "Y", reg6, "PC"}
	var parts []string
	for bit := 0; bit < 8; bit++ {
		if (mask & (1 << uint(bit))) != 0 {
			parts = append(parts, names[bit])
		}
	}
	if len(parts) == 0 {
		return "#$00"
	}
	return strings.Join(parts, ",")
}

package m6809

import "fmt"

// Symbol describes a known Dragon 32/64 memory-mapped hardware register,
// system RAM vector, or ROM entry point.
type Symbol struct {
	Name        string
	Description string
}

// Known Dragon 32 hardware registers, SAM control addresses, RAM vectors, and ROM routines.
var dragonSymbols = map[uint16]Symbol{
	// Low RAM / Interrupt Hook Vectors
	0x0100: {"VEC_SWI3", "RAM SWI3 vector"},
	0x0103: {"VEC_SWI2", "RAM SWI2 vector"},
	0x0106: {"VEC_SWI", "RAM SWI vector"},
	0x0109: {"VEC_NMI", "RAM NMI vector"},
	0x010C: {"VEC_IRQ", "RAM IRQ vector"},
	0x010F: {"VEC_FIRQ", "RAM FIRQ vector"},
	0x0112: {"TIMER_VAL", "BASIC 50Hz timer counter"},
	0x015A: {"JOY_R_HORIZ", "Right joystick X value"},
	0x015B: {"JOY_R_VERT", "Right joystick Y value"},
	0x015C: {"JOY_L_HORIZ", "Left joystick X value"},
	0x015D: {"JOY_L_VERT", "Left joystick Y value"},

	// VDG Default Text Screen
	0x0400: {"VDG_TEXT_START", "Default 32x16 text screen start"},
	0x05FF: {"VDG_TEXT_END", "Default 32x16 text screen end"},

	// Dragon 32 ROM Jump Table ($8000..$8020) & Common Routines
	0x8000: {"ROM_POLCAT_VEC", "Keyboard poll vector"},
	0x8006: {"ROM_POLCAT", "Scan keyboard (returns key in A, 0 if none)"},
	0x800C: {"ROM_CHROUT", "Output character in A to current device"},
	0x800F: {"ROM_CSRDON", "Start cassette and read leader"},
	0x8012: {"ROM_BLKIN", "Read cassette block"},
	0x8015: {"ROM_BLKOUT", "Write cassette block"},
	0x8018: {"ROM_JOYIN", "Read all 4 joystick axes into $015A-$015D"},
	0x801B: {"ROM_WRTLDR", "Write cassette leader"},
	0x90E5: {"ROM_OUTSTR", "Print NUL-terminated string at X+1"},
	0xB3BA: {"ROM_COLD_START", "Dragon 32 ROM cold-start / system init"},
	0xB54A: {"ROM_CHROUT_MAIN", "Character output routine"},
	0xB7CC: {"ROM_MEMCPY", "Copy B bytes (0=256) from X to U"},
	0xBA77: {"ROM_CLS", "Clear text screen"},
	0xBBB5: {"ROM_SOUND", "Play tone"},
	0xBD52: {"ROM_JOYIN_MAIN", "Read joysticks"},

	// PIA 0 (Keyboard, Joystick comparator, HSYNC/VSYNC IRQs)
	0xFF00: {"PIA0_DA", "PIA0 Port A data / keyboard rows & joystick buttons"},
	0xFF01: {"PIA0_CRA", "PIA0 Control A (HSYNC IRQ / MUX bit 0)"},
	0xFF02: {"PIA0_DB", "PIA0 Port B data / keyboard columns"},
	0xFF03: {"PIA0_CRB", "PIA0 Control B (VSYNC/FS IRQ / MUX bit 1)"},

	// PIA 1 (Sound DAC, Cassette, Printer, VDG mode)
	0xFF20: {"PIA1_DA", "PIA1 Port A (6-bit DAC sound / cassette / RS232)"},
	0xFF21: {"PIA1_CRA", "PIA1 Control A (cassette motor / CD IRQ)"},
	0xFF22: {"PIA1_DB", "PIA1 Port B (VDG mode bits 3-7 / 1-bit sound bit 1)"},
	0xFF23: {"PIA1_CRB", "PIA1 Control B (sound enable / cartridge FIRQ)"},

	// DragonDOS WD2797 FDC & Control Latch
	0xFF40: {"FDC_CMD_STAT", "DragonDOS WD2797 command/status register"},
	0xFF41: {"FDC_TRACK", "DragonDOS WD2797 track register"},
	0xFF42: {"FDC_SECTOR", "DragonDOS WD2797 sector register"},
	0xFF43: {"FDC_DATA", "DragonDOS WD2797 data register"},
	0xFF48: {"FDC_LATCH", "DragonDOS drive/motor/density/NMI latch"},

	// SAM MC6883 Control Registers (write to even=clear, odd=set)
	0xFFC0: {"SAM_V0_CLR", "SAM VDG mode bit V0 = 0"},
	0xFFC1: {"SAM_V0_SET", "SAM VDG mode bit V0 = 1"},
	0xFFC2: {"SAM_V1_CLR", "SAM VDG mode bit V1 = 0"},
	0xFFC3: {"SAM_V1_SET", "SAM VDG mode bit V1 = 1"},
	0xFFC4: {"SAM_V2_CLR", "SAM VDG mode bit V2 = 0"},
	0xFFC5: {"SAM_V2_SET", "SAM VDG mode bit V2 = 1"},
	0xFFC6: {"SAM_F0_CLR", "SAM display offset bit F0 = 0"},
	0xFFC7: {"SAM_F0_SET", "SAM display offset bit F0 = 1"},
	0xFFC8: {"SAM_F1_CLR", "SAM display offset bit F1 = 0"},
	0xFFC9: {"SAM_F1_SET", "SAM display offset bit F1 = 1"},
	0xFFCA: {"SAM_F2_CLR", "SAM display offset bit F2 = 0"},
	0xFFCB: {"SAM_F2_SET", "SAM display offset bit F2 = 1"},
	0xFFCC: {"SAM_F3_CLR", "SAM display offset bit F3 = 0"},
	0xFFCD: {"SAM_F3_SET", "SAM display offset bit F3 = 1"},
	0xFFCE: {"SAM_F4_CLR", "SAM display offset bit F4 = 0"},
	0xFFCF: {"SAM_F4_SET", "SAM display offset bit F4 = 1"},
	0xFFD0: {"SAM_F5_CLR", "SAM display offset bit F5 = 0"},
	0xFFD1: {"SAM_F5_SET", "SAM display offset bit F5 = 1"},
	0xFFD2: {"SAM_F6_CLR", "SAM display offset bit F6 = 0"},
	0xFFD3: {"SAM_F6_SET", "SAM display offset bit F6 = 1"},
	0xFFD4: {"SAM_P1_CLR", "SAM page select P1 = 0 (lower 32K)"},
	0xFFD5: {"SAM_P1_SET", "SAM page select P1 = 1 (upper 32K)"},
	0xFFD6: {"SAM_R0_CLR", "SAM CPU rate R0 = 0"},
	0xFFD7: {"SAM_R0_SET", "SAM CPU rate R0 = 1"},
	0xFFD8: {"SAM_R1_CLR", "SAM CPU rate R1 = 0"},
	0xFFD9: {"SAM_R1_SET", "SAM CPU rate R1 = 1 (double speed)"},
	0xFFDA: {"SAM_M0_CLR", "SAM memory size M0 = 0"},
	0xFFDB: {"SAM_M0_SET", "SAM memory size M0 = 1"},
	0xFFDC: {"SAM_M1_CLR", "SAM memory size M1 = 0"},
	0xFFDD: {"SAM_M1_SET", "SAM memory size M1 = 1"},
	0xFFDE: {"SAM_TY_ROM", "SAM map type = 0 (32K RAM + 32K ROM)"},
	0xFFDF: {"SAM_TY_RAM", "SAM map type = 1 (64K all-RAM)"},

	// MC6809 Hardware Interrupt Vectors
	0xFFF2: {"HW_VEC_SWI3", "Hardware SWI3 vector"},
	0xFFF4: {"HW_VEC_SWI2", "Hardware SWI2 vector"},
	0xFFF6: {"HW_VEC_FIRQ", "Hardware FIRQ vector"},
	0xFFF8: {"HW_VEC_IRQ", "Hardware IRQ vector"},
	0xFFFA: {"HW_VEC_SWI", "Hardware SWI vector"},
	0xFFFC: {"HW_VEC_NMI", "Hardware NMI vector"},
	0xFFFE: {"HW_VEC_RESET", "Hardware RESET vector"},
}

// LookupDragonSymbol resolves an address to a known Dragon 32 hardware/ROM symbol.
func LookupDragonSymbol(addr uint16) (Symbol, bool) {
	if sym, ok := dragonSymbols[addr]; ok {
		return sym, true
	}
	// PIA 0/1 mirrors ($FF04-$FF1F mirror $FF00-$FF03; $FF24-$FF3F mirror $FF20-$FF23).
	if addr >= 0xFF04 && addr <= 0xFF1F {
		base := 0xFF00 | (addr & 0x03)
		if sym, ok := dragonSymbols[base]; ok {
			return Symbol{
				Name:        fmt.Sprintf("%s_MIRROR", sym.Name),
				Description: fmt.Sprintf("Mirror of $%04X (%s)", base, sym.Description),
			}, true
		}
	}
	if addr >= 0xFF24 && addr <= 0xFF3F {
		base := 0xFF20 | (addr & 0x03)
		if sym, ok := dragonSymbols[base]; ok {
			return Symbol{
				Name:        fmt.Sprintf("%s_MIRROR", sym.Name),
				Description: fmt.Sprintf("Mirror of $%04X (%s)", base, sym.Description),
			}, true
		}
	}
	return Symbol{}, false
}

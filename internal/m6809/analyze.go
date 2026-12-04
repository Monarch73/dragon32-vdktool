package m6809

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"vdktool/internal/dragondos"
)

// Options controls disassembly and analysis behavior.
type Options struct {
	LoadAddr      uint16
	ExecAddr      uint16
	PayloadOffset int
	ExtraEntries  []uint16
	Linear        bool
	SourceName    string
}

// StringRef represents a printable ASCII string discovered in a data region.
type StringRef struct {
	Addr  uint16 `json:"addr"`
	Value string `json:"value"`
}

// ExternalRef summarizes references to an address outside the loaded binary
// (hardware registers, ROM routines, or relocated code/RAM).
type ExternalRef struct {
	Addr        uint16   `json:"addr"`
	Symbol      string   `json:"symbol,omitempty"`
	Description string   `json:"description,omitempty"`
	Callers     []uint16 `json:"referenced_from"`
}

// SubInfo summarizes a discovered subroutine inside the binary.
type SubInfo struct {
	Addr    uint16   `json:"addr"`
	Label   string   `json:"label"`
	Callers []uint16 `json:"callers"`
}

// Analysis holds the full disassembly and metadata of a 6809 binary.
type Analysis struct {
	SourceName   string
	LoadAddr     uint16
	EndAddr      uint16
	ExecAddr     uint16
	Length       int
	Linear       bool
	Data         []byte
	Instructions map[int]*DecodedInst
	CodeBytes    []bool
	Labels       map[uint16]string
	XRefs        map[uint16][]uint16
	Subroutines  []SubInfo
	ExternalRefs []ExternalRef
	Strings      []StringRef
	CodeByteCnt  int
	DataByteCnt  int
	InstCount    int
}

// AnalyzeDragonDOS parses a DragonDOS binary file (stripping the 9-byte $55 02 ... $AA
// header if present) and runs MC6809E disassembly and static analysis.
func AnalyzeDragonDOS(fileData []byte, opts Options) (*Analysis, error) {
	payload := fileData
	if hdr, ok := dragondos.ParseFileHeader(fileData); ok {
		if hdr.Type != dragondos.FileTypeBinary {
			return nil, fmt.Errorf("file has DragonDOS type %s, not BIN", hdr.Type)
		}
		if opts.LoadAddr == 0 {
			opts.LoadAddr = hdr.LoadAddress
		}
		if opts.ExecAddr == 0 {
			opts.ExecAddr = hdr.ExecAddress
		}
		payload = fileData[dragondos.DragonDOSHeaderLength:]
		if int(hdr.Length) <= len(payload) {
			payload = payload[:hdr.Length]
		}
	}
	if opts.PayloadOffset > 0 {
		if opts.PayloadOffset >= len(payload) {
			return nil, fmt.Errorf("payload offset 0x%X exceeds payload size %d", opts.PayloadOffset, len(payload))
		}
		payload = payload[opts.PayloadOffset:]
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("empty binary payload")
	}
	return Analyze(payload, opts), nil
}

// Analyze disassembles and analyzes a raw 6809 machine-code payload.
func Analyze(payload []byte, opts Options) *Analysis {
	endAddr := uint16(int(opts.LoadAddr) + len(payload) - 1)
	a := &Analysis{
		SourceName:   opts.SourceName,
		LoadAddr:     opts.LoadAddr,
		EndAddr:      endAddr,
		ExecAddr:     opts.ExecAddr,
		Length:       len(payload),
		Linear:       opts.Linear,
		Data:         payload,
		Instructions: make(map[int]*DecodedInst),
		CodeBytes:    make([]bool, len(payload)),
		Labels:       make(map[uint16]string),
		XRefs:        make(map[uint16][]uint16),
	}

	inRange := func(addr uint16) (int, bool) {
		off := int(addr) - int(a.LoadAddr)
		if off < 0 || off >= len(payload) {
			return -1, false
		}
		return off, true
	}

	callTargets := make(map[uint16][]uint16)
	jumpTargets := make(map[uint16]bool)
	dataTargets := make(map[uint16]bool)
	extRefMap := make(map[uint16][]uint16)

	addXRef := func(target, from uint16) {
		list := a.XRefs[target]
		for _, existing := range list {
			if existing == from {
				return
			}
		}
		a.XRefs[target] = append(list, from)
	}

	addExtRef := func(target, from uint16) {
		list := extRefMap[target]
		for _, existing := range list {
			if existing == from {
				return
			}
		}
		extRefMap[target] = append(list, from)
	}

	recordInstRefs := func(inst *DecodedInst) {
		if inst.HasTarget {
			if _, ok := inRange(inst.TargetAddr); ok {
				addXRef(inst.TargetAddr, inst.Addr)
				if inst.Flow == FlowCall {
					callTargets[inst.TargetAddr] = appendUnique(callTargets[inst.TargetAddr], inst.Addr)
				} else {
					jumpTargets[inst.TargetAddr] = true
				}
			} else {
				addExtRef(inst.TargetAddr, inst.Addr)
			}
		}
		if inst.HasMemRef && (!inst.HasTarget || inst.MemRefAddr != inst.TargetAddr) {
			if _, ok := inRange(inst.MemRefAddr); ok {
				dataTargets[inst.MemRefAddr] = true
				addXRef(inst.MemRefAddr, inst.Addr)
			} else if inst.Mode != ModeWordImmediate {
				// Track external memory accesses (hardware I/O, ROM, RAM vectors).
				addExtRef(inst.MemRefAddr, inst.Addr)
			} else if _, isKnown := LookupDragonSymbol(inst.MemRefAddr); isKnown {
				// Also track immediate loads of well-known hardware/ROM addresses (e.g. LDX #$FF00, LDU #$0400).
				addExtRef(inst.MemRefAddr, inst.Addr)
			}
		}
	}

	if opts.Linear {
		for off := 0; off < len(payload); {
			inst := Decode(payload, a.LoadAddr, off)
			if inst.Illegal {
				off++
				continue
			}
			instCopy := inst
			a.Instructions[off] = &instCopy
			for b := 0; b < len(inst.Bytes) && off+b < len(payload); b++ {
				a.CodeBytes[off+b] = true
			}
			recordInstRefs(&instCopy)
			off += len(inst.Bytes)
		}
	} else {
		// Recursive descent starting from ExecAddr (plus any user-specified extra entries).
		var queue []int
		queued := make(map[int]bool)
		enqueue := func(addr uint16) {
			if off, ok := inRange(addr); ok && !queued[off] {
				queued[off] = true
				queue = append(queue, off)
			}
		}

		enqueue(opts.ExecAddr)
		for _, e := range opts.ExtraEntries {
			enqueue(e)
		}

		for len(queue) > 0 {
			off := queue[0]
			queue = queue[1:]

			for off >= 0 && off < len(payload) {
				if _, already := a.Instructions[off]; already {
					break
				}
				if a.CodeBytes[off] {
					// Target landed inside an already-decoded instruction; stop this path.
					break
				}

				inst := Decode(payload, a.LoadAddr, off)
				if inst.Illegal {
					break
				}

				// Ensure no overlap with an already-decoded instruction.
				overlap := false
				for b := 0; b < len(inst.Bytes); b++ {
					if off+b >= len(payload) || a.CodeBytes[off+b] {
						overlap = true
						break
					}
				}
				if overlap {
					break
				}

				instCopy := inst
				a.Instructions[off] = &instCopy
				for b := 0; b < len(inst.Bytes); b++ {
					a.CodeBytes[off+b] = true
				}
				recordInstRefs(&instCopy)

				// Follow indirect extended pointer JMP/JSR [$xxxx] if pointer resides in image.
				if (inst.Mnemonic == "JMP" || inst.Mnemonic == "JSR") && inst.IsIndirect && inst.HasMemRef {
					if ptrOff, ok := inRange(inst.MemRefAddr); ok && ptrOff+2 <= len(payload) {
						ptrTarget := binary.BigEndian.Uint16(payload[ptrOff : ptrOff+2])
						if _, ok2 := inRange(ptrTarget); ok2 {
							enqueue(ptrTarget)
						}
					}
				}

				if inst.HasTarget {
					enqueue(inst.TargetAddr)
				}

				// Stop fall-through on unconditional control transfers.
				if inst.Flow == FlowJump || inst.Flow == FlowReturn || inst.Flow == FlowIndirectJump {
					break
				}
				off += len(inst.Bytes)
			}
		}
	}

	// Build labels with priority: entry > sub > loc > data.
	if _, ok := inRange(opts.ExecAddr); ok {
		a.Labels[opts.ExecAddr] = fmt.Sprintf("entry_%04X", opts.ExecAddr)
	}
	for _, e := range opts.ExtraEntries {
		if _, ok := inRange(e); ok {
			if _, exists := a.Labels[e]; !exists {
				a.Labels[e] = fmt.Sprintf("entry_%04X", e)
			}
		}
	}
	for addr := range callTargets {
		if _, exists := a.Labels[addr]; !exists {
			a.Labels[addr] = fmt.Sprintf("sub_%04X", addr)
		}
	}
	for addr := range jumpTargets {
		if _, exists := a.Labels[addr]; !exists {
			a.Labels[addr] = fmt.Sprintf("loc_%04X", addr)
		}
	}
	for addr := range dataTargets {
		if _, exists := a.Labels[addr]; !exists {
			if off, ok := inRange(addr); ok && !a.CodeBytes[off] {
				a.Labels[addr] = fmt.Sprintf("data_%04X", addr)
			}
		}
	}

	// Compute stats.
	a.InstCount = len(a.Instructions)
	for _, isCode := range a.CodeBytes {
		if isCode {
			a.CodeByteCnt++
		} else {
			a.DataByteCnt++
		}
	}

	// Sort subroutines list.
	for addr, callers := range callTargets {
		sortUint16s(callers)
		a.Subroutines = append(a.Subroutines, SubInfo{
			Addr:    addr,
			Label:   a.Labels[addr],
			Callers: callers,
		})
	}
	sort.Slice(a.Subroutines, func(i, j int) bool { return a.Subroutines[i].Addr < a.Subroutines[j].Addr })

	// Sort external references.
	for addr, callers := range extRefMap {
		sortUint16s(callers)
		ref := ExternalRef{Addr: addr, Callers: callers}
		if sym, ok := LookupDragonSymbol(addr); ok {
			ref.Symbol = sym.Name
			ref.Description = sym.Description
		}
		a.ExternalRefs = append(a.ExternalRefs, ref)
	}
	sort.Slice(a.ExternalRefs, func(i, j int) bool { return a.ExternalRefs[i].Addr < a.ExternalRefs[j].Addr })

	// Extract printable ASCII strings from data regions.
	a.Strings = extractStrings(payload, a.LoadAddr, a.CodeBytes, 4)

	return a
}

// FormatASM renders the analysis as an AI- and human-readable annotated 6809 assembly listing.
func (a *Analysis) FormatASM() string {
	var sb strings.Builder

	modeStr := "recursive-descent"
	if a.Linear {
		modeStr = "linear"
	}

	sb.WriteString("; ============================================================================\n")
	if a.SourceName != "" {
		fmt.Fprintf(&sb, "; Dragon 32 MC6809E Disassembly: %s\n", a.SourceName)
	} else {
		sb.WriteString("; Dragon 32 MC6809E Disassembly\n")
	}
	fmt.Fprintf(&sb, "; Load Range:  $%04X - $%04X (%d bytes)\n", a.LoadAddr, a.EndAddr, a.Length)
	fmt.Fprintf(&sb, "; Entry Point: $%04X\n", a.ExecAddr)
	fmt.Fprintf(&sb, "; Mode:        %s\n", modeStr)
	fmt.Fprintf(&sb, "; Coverage:    %d bytes code (%d instructions, %d subroutines), %d bytes data\n",
		a.CodeByteCnt, a.InstCount, len(a.Subroutines), a.DataByteCnt)

	if len(a.Subroutines) > 0 {
		sb.WriteString(";\n; Discovered Subroutines:\n")
		for _, sub := range a.Subroutines {
			fmt.Fprintf(&sb, ";   %-12s ($%04X)  called %d time(s) from %s\n",
				sub.Label, sub.Addr, len(sub.Callers), formatAddrList(sub.Callers, 6))
		}
	}

	if len(a.ExternalRefs) > 0 {
		sb.WriteString(";\n; Hardware / ROM / External References:\n")
		for _, ref := range a.ExternalRefs {
			if ref.Symbol != "" {
				fmt.Fprintf(&sb, ";   $%04X  %-18s %s (from %s)\n",
					ref.Addr, ref.Symbol, ref.Description, formatAddrList(ref.Callers, 5))
			} else {
				fmt.Fprintf(&sb, ";   $%04X  %-18s external address (from %s)\n",
					ref.Addr, "(external)", formatAddrList(ref.Callers, 5))
			}
		}
	}

	if len(a.Strings) > 0 {
		sb.WriteString(";\n; ASCII Strings in Data Regions:\n")
		limit := len(a.Strings)
		if limit > 60 {
			limit = 60
		}
		for i := 0; i < limit; i++ {
			st := a.Strings[i]
			fmt.Fprintf(&sb, ";   $%04X  %q\n", st.Addr, st.Value)
		}
		if len(a.Strings) > limit {
			fmt.Fprintf(&sb, ";   ... (%d more strings omitted from header summary)\n", len(a.Strings)-limit)
		}
	}

	sb.WriteString("; ============================================================================\n\n")
	fmt.Fprintf(&sb, "            ORG   $%04X\n\n", a.LoadAddr)

	for off := 0; off < len(a.Data); {
		addr := uint16(int(a.LoadAddr) + off)

		if inst, ok := a.Instructions[off]; ok {
			if lbl, hasLbl := a.Labels[addr]; hasLbl {
				sb.WriteString("\n")
				writeLabelLine(&sb, lbl, a.XRefs[addr])
			}
			a.writeInstLine(&sb, inst)
			off += len(inst.Bytes)
			continue
		}

		// Data region: emit until next instruction or next label.
		if lbl, hasLbl := a.Labels[addr]; hasLbl {
			sb.WriteString("\n")
			writeLabelLine(&sb, lbl, a.XRefs[addr])
		}

		// Determine maximal contiguous data slice before next code byte or next label.
		dataEnd := off + 1
		for dataEnd < len(a.Data) && !a.CodeBytes[dataEnd] {
			nextAddr := uint16(int(a.LoadAddr) + dataEnd)
			if _, hasLbl := a.Labels[nextAddr]; hasLbl {
				break
			}
			dataEnd++
		}

		off = a.writeDataSlice(&sb, off, dataEnd)
	}

	return sb.String()
}

// FormatJSON exports the structured disassembly (summary, instructions, data/strings, xrefs) as JSON.
func (a *Analysis) FormatJSON() (string, error) {
	type jsonInst struct {
		Addr       string `json:"addr"`
		Bytes      string `json:"bytes"`
		Label      string `json:"label,omitempty"`
		Mnemonic   string `json:"mnemonic"`
		Operand    string `json:"operand,omitempty"`
		Target     string `json:"target,omitempty"`
		Annotation string `json:"annotation,omitempty"`
	}
	type jsonOut struct {
		SourceName   string        `json:"source_name,omitempty"`
		LoadAddr     string        `json:"load_addr"`
		EndAddr      string        `json:"end_addr"`
		ExecAddr     string        `json:"exec_addr"`
		Length       int           `json:"length"`
		Mode         string        `json:"mode"`
		CodeBytes    int           `json:"code_bytes"`
		DataBytes    int           `json:"data_bytes"`
		InstCount    int           `json:"instruction_count"`
		Subroutines  []SubInfo     `json:"subroutines,omitempty"`
		ExternalRefs []ExternalRef `json:"external_refs,omitempty"`
		Strings      []StringRef   `json:"strings,omitempty"`
		Instructions []jsonInst    `json:"instructions"`
	}

	modeStr := "recursive-descent"
	if a.Linear {
		modeStr = "linear"
	}

	var offsets []int
	for off := range a.Instructions {
		offsets = append(offsets, off)
	}
	sort.Ints(offsets)

	insts := make([]jsonInst, 0, len(offsets))
	for _, off := range offsets {
		inst := a.Instructions[off]
		operand, comment := a.formatOperandAndComment(inst)
		ji := jsonInst{
			Addr:       fmt.Sprintf("$%04X", inst.Addr),
			Bytes:      formatHexBytes(inst.Bytes),
			Label:      a.Labels[inst.Addr],
			Mnemonic:   inst.Mnemonic,
			Operand:    operand,
			Annotation: comment,
		}
		if inst.HasTarget {
			ji.Target = fmt.Sprintf("$%04X", inst.TargetAddr)
		}
		insts = append(insts, ji)
	}

	out := jsonOut{
		SourceName:   a.SourceName,
		LoadAddr:     fmt.Sprintf("$%04X", a.LoadAddr),
		EndAddr:      fmt.Sprintf("$%04X", a.EndAddr),
		ExecAddr:     fmt.Sprintf("$%04X", a.ExecAddr),
		Length:       a.Length,
		Mode:         modeStr,
		CodeBytes:    a.CodeByteCnt,
		DataBytes:    a.DataByteCnt,
		InstCount:    a.InstCount,
		Subroutines:  a.Subroutines,
		ExternalRefs: a.ExternalRefs,
		Strings:      a.Strings,
		Instructions: insts,
	}

	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw) + "\n", nil
}

func writeLabelLine(sb *strings.Builder, label string, xrefs []uint16) {
	if len(xrefs) > 0 {
		sorted := append([]uint16(nil), xrefs...)
		sortUint16s(sorted)
		fmt.Fprintf(sb, "%s:  ; xrefs: %s\n", label, formatAddrList(sorted, 8))
	} else {
		fmt.Fprintf(sb, "%s:\n", label)
	}
}

func (a *Analysis) writeInstLine(sb *strings.Builder, inst *DecodedInst) {
	operand, comment := a.formatOperandAndComment(inst)
	hexStr := formatHexBytes(inst.Bytes)
	if comment != "" {
		fmt.Fprintf(sb, "%04X  %-12s %-5s %-22s ; %s\n", inst.Addr, hexStr, inst.Mnemonic, operand, comment)
	} else if operand != "" {
		fmt.Fprintf(sb, "%04X  %-12s %-5s %s\n", inst.Addr, hexStr, inst.Mnemonic, operand)
	} else {
		fmt.Fprintf(sb, "%04X  %-12s %s\n", inst.Addr, hexStr, inst.Mnemonic)
	}
}

func (a *Analysis) formatOperandAndComment(inst *DecodedInst) (string, string) {
	operand := inst.Operand
	var comments []string

	// Replace branch/call/jump numeric target with label or symbol when known.
	if inst.HasTarget {
		if lbl, ok := a.Labels[inst.TargetAddr]; ok {
			operand = strings.Replace(operand, fmt.Sprintf("$%04X", inst.TargetAddr), lbl, 1)
		} else if sym, ok := LookupDragonSymbol(inst.TargetAddr); ok {
			operand = strings.Replace(operand, fmt.Sprintf("$%04X", inst.TargetAddr), sym.Name, 1)
			comments = append(comments, fmt.Sprintf("$%04X %s", inst.TargetAddr, sym.Description))
		} else if int(inst.TargetAddr) < int(a.LoadAddr) || int(inst.TargetAddr) >= int(a.LoadAddr)+len(a.Data) {
			comments = append(comments, fmt.Sprintf("external target $%04X", inst.TargetAddr))
		}
	}

	// Annotate memory references (hardware registers, ROM symbols, or internal data labels).
	if inst.HasMemRef && (!inst.HasTarget || inst.MemRefAddr != inst.TargetAddr) {
		if sym, ok := LookupDragonSymbol(inst.MemRefAddr); ok {
			comments = append(comments, fmt.Sprintf("%s: %s", sym.Name, sym.Description))
		} else if lbl, ok := a.Labels[inst.MemRefAddr]; ok {
			comments = append(comments, lbl)
		}
	}

	if inst.PullsPC {
		comments = append(comments, "return via stack")
	}

	return operand, strings.Join(comments, "; ")
}

func (a *Analysis) writeDataSlice(sb *strings.Builder, start, end int) int {
	pos := start
	for pos < end {
		addr := uint16(int(a.LoadAddr) + pos)

		// 1. Collapse long repeated byte runs (>= 32 identical bytes).
		runLen := 1
		for pos+runLen < end && a.Data[pos+runLen] == a.Data[pos] {
			runLen++
		}
		if runLen >= 32 {
			endAddr := uint16(int(addr) + runLen - 1)
			fmt.Fprintf(sb, "%04X  %-12s %-5s $%02X,%-17d ; $%04X-$%04X (%d repeated bytes)\n",
				addr, fmt.Sprintf("%02X..", a.Data[pos]), "FILL", a.Data[pos], runLen, addr, endAddr, runLen)
			pos += runLen
			continue
		}

		// 2. Emit printable ASCII string runs (>= 4 chars) as FCC.
		strLen := 0
		for pos+strLen < end && isPrintableASCII(a.Data[pos+strLen]) && strLen < 40 {
			strLen++
		}
		if strLen >= 4 {
			text := string(a.Data[pos : pos+strLen])
			escaped := strings.ReplaceAll(text, `"`, `\"`)
			fmt.Fprintf(sb, "%04X  %-12s %-5s \"%s\"\n",
				addr, fmt.Sprintf("(%dB)", strLen), "FCC", escaped)
			pos += strLen
			continue
		}

		// 3. Emit raw binary bytes as FCB (up to 8 bytes per line, stopping before a string or long fill).
		chunk := 0
		for pos+chunk < end && chunk < 8 {
			if chunk > 0 {
				// Stop early if an ASCII string (>=4) or long repeat (>=32) starts here.
				if countPrintable(a.Data, pos+chunk, end) >= 4 {
					break
				}
				if countRepeat(a.Data, pos+chunk, end) >= 32 {
					break
				}
			}
			chunk++
		}
		slice := a.Data[pos : pos+chunk]
		var hexParts []string
		var asciiPreview strings.Builder
		for _, b := range slice {
			hexParts = append(hexParts, fmt.Sprintf("$%02X", b))
			if isPrintableASCII(b) {
				asciiPreview.WriteByte(b)
			} else {
				asciiPreview.WriteByte('.')
			}
		}
		fmt.Fprintf(sb, "%04X  %-12s %-5s %-31s ; %s\n",
			addr, "", "FCB", strings.Join(hexParts, ","), asciiPreview.String())
		pos += chunk
	}
	return end
}

func extractStrings(data []byte, loadAddr uint16, codeBytes []bool, minLen int) []StringRef {
	var res []StringRef
	for i := 0; i < len(data); {
		if codeBytes[i] || !isPrintableASCII(data[i]) {
			i++
			continue
		}
		start := i
		for i < len(data) && !codeBytes[i] && isPrintableASCII(data[i]) {
			i++
		}
		if i-start >= minLen {
			s := strings.TrimSpace(string(data[start:i]))
			if len(s) >= minLen {
				res = append(res, StringRef{
					Addr:  uint16(int(loadAddr) + start),
					Value: s,
				})
			}
		}
	}
	return res
}

func isPrintableASCII(b byte) bool {
	return b >= 0x20 && b <= 0x7E
}

func countPrintable(data []byte, start, end int) int {
	n := 0
	for start+n < end && isPrintableASCII(data[start+n]) {
		n++
	}
	return n
}

func countRepeat(data []byte, start, end int) int {
	if start >= end {
		return 0
	}
	b := data[start]
	n := 1
	for start+n < end && data[start+n] == b {
		n++
	}
	return n
}

func formatHexBytes(b []byte) string {
	var sb strings.Builder
	for _, v := range b {
		fmt.Fprintf(&sb, "%02X", v)
	}
	return sb.String()
}

func formatAddrList(addrs []uint16, limit int) string {
	n := len(addrs)
	if n > limit {
		n = limit
	}
	parts := make([]string, n)
	for i := 0; i < n; i++ {
		parts[i] = fmt.Sprintf("$%04X", addrs[i])
	}
	s := strings.Join(parts, ", ")
	if len(addrs) > limit {
		s += fmt.Sprintf(" (+%d more)", len(addrs)-limit)
	}
	return s
}

func appendUnique(slice []uint16, v uint16) []uint16 {
	for _, existing := range slice {
		if existing == v {
			return slice
		}
	}
	return append(slice, v)
}

func sortUint16s(s []uint16) {
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
}

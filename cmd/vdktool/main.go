package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"vdktool/internal/basic"
	"vdktool/internal/dragondos"
	"vdktool/internal/m6809"
	"vdktool/internal/vdk"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing command")
	}

	cmd := strings.ToLower(args[0])
	rest := args[1:]

	switch cmd {
	case "info":
		return runInfo(rest, stdout, stderr)
	case "list", "ls":
		return runList(rest, stdout, stderr)
	case "extract", "x":
		return runExtract(rest, stdout, stderr)
	case "detokenize", "bas":
		return runDetokenize(rest, stdout, stderr)
	case "disasm", "disam", "dis", "decompile":
		return runDisasm(rest, stdin, stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "vdktool - inspect, list, extract, detokenize, and disassemble Dragon 32/64 VDK disk images")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  vdktool info <image.vdk>")
	fmt.Fprintln(w, "  vdktool list [--all] <image.vdk>")
	fmt.Fprintln(w, "  vdktool extract [-o <dir>] [--strip-header] [--detokenize] [--disasm] [--force] [--all] <image.vdk> [FILENAME ...]")
	fmt.Fprintln(w, "  vdktool detokenize [-o <file>] <image.vdk> <FILENAME>")
	fmt.Fprintln(w, "  vdktool detokenize [-o <file>] <extracted.bas>")
	fmt.Fprintln(w, "  vdktool disasm [-o <file>] [--unwrap|--no-unwrap] [--linear] [--json] [--load <hex>] [--exec <hex>] [--offset <hex>] [--entry <hex,...>] <image.vdk> <FILENAME>")
	fmt.Fprintln(w, "  vdktool disasm [-o <file>] [--unwrap|--no-unwrap] [--linear] [--json] [--load <hex>] [--exec <hex>] [--offset <hex>] [--entry <hex,...>] <extracted.bin>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  info        Show VDK header metadata and DragonDOS volume summary")
	fmt.Fprintln(w, "  list        List files stored in the DragonDOS directory (alias: ls)")
	fmt.Fprintln(w, "  extract     Extract all or selected files from the VDK image (alias: x)")
	fmt.Fprintln(w, "  detokenize  Convert a Dragon 32/DragonDOS BASIC file into readable text (alias: bas)")
	fmt.Fprintln(w, "  disasm      Disassemble & analyze a 6809E BIN file into annotated ASM or JSON (aliases: dis, decompile)")
}

func runInfo(args []string, stdout, stderr io.Writer) error {
	fsFlags := flag.NewFlagSet("info", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	positional, err := parseInterspersedFlags(fsFlags, args)
	if err != nil {
		return err
	}
	if len(positional) != 1 {
		return errors.New("usage: vdktool info <image.vdk>")
	}

	path := positional[0]
	disk, err := vdk.Open(path)
	if err != nil {
		return err
	}

	h := disk.Header
	fmt.Fprintf(stdout, "File:             %s (%d bytes)\n", path, disk.FileSize)
	fmt.Fprintf(stdout, "VDK Version:      0x%02X (compat 0x%02X)\n", h.Version, h.CompatVersion)
	fmt.Fprintf(stdout, "Header Length:    %d bytes\n", h.HeaderLength)
	fmt.Fprintf(stdout, "Source:           %s (v0x%02X)\n", formatSourceID(h.SourceID), h.SourceVersion)
	if h.DiskName != "" {
		fmt.Fprintf(stdout, "Disk Name:        %s\n", h.DiskName)
	}
	fmt.Fprintf(stdout, "VDK Geometry:     %d cylinders, %d head(s), %d sectors/track (%d-byte sectors)\n",
		h.Cylinders, h.Heads, vdk.SectorsPerTrack, vdk.SectorSize)
	fmt.Fprintf(stdout, "Write Protect:    %v\n", h.WriteProtect)
	if disk.Truncated {
		fmt.Fprintf(stdout, "Image Status:     TRUNCATED (missing trailing sectors zero-padded)\n")
	}

	ddos, err := dragondos.Open(disk)
	if err != nil {
		fmt.Fprintf(stdout, "DragonDOS:        unavailable (%v)\n", err)
		return nil
	}
	vol := ddos.VolumeInfo()
	if !vol.ValidGeometry {
		fmt.Fprintf(stdout, "DragonDOS:        invalid (%s)\n", vol.GeometryWarning)
		return nil
	}
	fmt.Fprintf(stdout, "DragonDOS:        valid (%d tracks, %d sectors/track, %d head(s))\n",
		vol.Tracks, vol.SectorsPerTrack, vol.Heads)
	fmt.Fprintf(stdout, "Sector Usage:     %d used / %d free / %d total (%d bytes free)\n",
		vol.UsedSectors, vol.FreeSectors, vol.TotalSectors, vol.FreeSectors*vdk.SectorSize)
	if vol.GeometryWarning != "" {
		fmt.Fprintf(stdout, "Warning:          %s\n", vol.GeometryWarning)
	}
	return nil
}

func runList(args []string, stdout, stderr io.Writer) error {
	fsFlags := flag.NewFlagSet("list", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	showAll := fsFlags.Bool("all", false, "include deleted directory entries")
	positional, err := parseInterspersedFlags(fsFlags, args)
	if err != nil {
		return err
	}
	if len(positional) != 1 {
		return errors.New("usage: vdktool list [--all] <image.vdk>")
	}

	disk, err := vdk.Open(positional[0])
	if err != nil {
		return err
	}
	ddos, err := dragondos.Open(disk)
	if err != nil {
		return err
	}
	files, err := ddos.List(*showAll)
	if err != nil {
		return err
	}

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSIZE\tSECTORS\tFLAGS\tTYPE\tLOAD\tEXEC")
	totalBytes := 0
	for _, f := range files {
		flagStr := formatEntryFlags(f)
		typeStr, loadStr, execStr := "RAW", "-", "-"
		if f.Header != nil {
			typeStr = f.Header.Type.String()
			loadStr = fmt.Sprintf("$%04X", f.Header.LoadAddress)
			execStr = fmt.Sprintf("$%04X", f.Header.ExecAddress)
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\t%s\t%s\n",
			f.FullName, f.Size, f.TotalSectors, flagStr, typeStr, loadStr, execStr)
		if !f.Deleted {
			totalBytes += f.Size
		}
		for _, w := range f.Warnings {
			fmt.Fprintf(stderr, "warning: %s: %s\n", f.FullName, w)
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	vol := ddos.VolumeInfo()
	fmt.Fprintf(stdout, "\n%d file(s), %d bytes; %d free sectors (%d bytes free)\n",
		len(files), totalBytes, vol.FreeSectors, vol.FreeSectors*vdk.SectorSize)
	return nil
}

func runExtract(args []string, stdout, stderr io.Writer) error {
	fsFlags := flag.NewFlagSet("extract", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	outDir := fsFlags.String("o", ".", "output directory")
	stripHeader := fsFlags.Bool("strip-header", false, "strip 9-byte DragonDOS $55..$AA file header when present")
	detok := fsFlags.Bool("detokenize", false, "also write detokenized .bas.txt files for BASIC programs")
	disasm := fsFlags.Bool("disasm", false, "also write annotated 6809E .asm files for BIN programs")
	force := fsFlags.Bool("force", false, "overwrite existing output files")
	includeDeleted := fsFlags.Bool("all", false, "allow extracting deleted entries")

	positional, err := parseInterspersedFlags(fsFlags, args)
	if err != nil {
		return err
	}
	if len(positional) < 1 {
		return errors.New("usage: vdktool extract [-o <dir>] [--strip-header] [--detokenize] [--disasm] [--force] [--all] <image.vdk> [FILENAME ...]")
	}

	imagePath := positional[0]
	wantedList := positional[1:]
	wanted := make(map[string]bool, len(wantedList))
	matched := make(map[string]bool, len(wantedList))
	for _, name := range wantedList {
		wanted[strings.ToUpper(strings.TrimSpace(name))] = true
	}

	disk, err := vdk.Open(imagePath)
	if err != nil {
		return err
	}
	ddos, err := dragondos.Open(disk)
	if err != nil {
		return err
	}
	files, err := ddos.List(*includeDeleted)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return fmt.Errorf("create output directory %q: %w", *outDir, err)
	}

	usedOutNames := make(map[string]int)
	extracted := 0
	for _, f := range files {
		upperName := strings.ToUpper(f.FullName)
		if len(wanted) > 0 {
			if !wanted[upperName] {
				continue
			}
			matched[upperName] = true
		}

		rawData, err := ddos.ReadFile(f, false)
		if err != nil {
			return err
		}
		writeData := rawData
		if *stripHeader {
			writeData, err = ddos.ReadFile(f, true)
			if err != nil {
				return err
			}
		}

		safeName := sanitizeFilename(f.FullName, f.Index)
		lowerKey := strings.ToLower(safeName)
		if count := usedOutNames[lowerKey]; count > 0 {
			safeName = fmt.Sprintf("%s.slot%d", safeName, f.Index)
		}
		usedOutNames[lowerKey]++

		destPath := filepath.Join(*outDir, safeName)
		if err := writeOutputFile(destPath, writeData, *force); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "extracted %s -> %s (%d bytes)\n", f.FullName, destPath, len(writeData))
		extracted++

		if *detok && f.Header != nil && f.Header.Type == dragondos.FileTypeBASIC {
			res, err := basic.Detokenize(rawData)
			if err != nil {
				fmt.Fprintf(stderr, "warning: detokenize %s: %v\n", f.FullName, err)
			} else {
				txtPath := destPath + ".txt"
				if err := writeOutputFile(txtPath, []byte(res.SourceText), *force); err != nil {
					return err
				}
				fmt.Fprintf(stdout, "  detokenized -> %s (%d lines)\n", txtPath, len(res.Lines))
				for _, w := range res.Warnings {
					fmt.Fprintf(stderr, "warning: %s: %s\n", f.FullName, w)
				}
			}
		}

		if *disasm && f.Header != nil && f.Header.Type == dragondos.FileTypeBinary {
			analysis, err := m6809.AnalyzeDragonDOS(rawData, m6809.Options{SourceName: f.FullName})
			if err != nil {
				fmt.Fprintf(stderr, "warning: disasm %s: %v\n", f.FullName, err)
			} else {
				asmPath := destPath + ".asm"
				if err := writeOutputFile(asmPath, []byte(analysis.FormatASM()), *force); err != nil {
					return err
				}
				fmt.Fprintf(stdout, "  disassembled -> %s (%d instructions, %d subroutines)\n",
					asmPath, analysis.InstCount, len(analysis.Subroutines))
			}
		}
	}

	for name := range wanted {
		if !matched[name] {
			return fmt.Errorf("file %q not found in %s", name, imagePath)
		}
	}

	fmt.Fprintf(stdout, "done: %d file(s) extracted\n", extracted)
	return nil
}

func runDetokenize(args []string, stdout, stderr io.Writer) error {
	fsFlags := flag.NewFlagSet("detokenize", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	outFile := fsFlags.String("o", "", "write detokenized BASIC to file instead of stdout")
	positional, err := parseInterspersedFlags(fsFlags, args)
	if err != nil {
		return err
	}
	if len(positional) < 1 || len(positional) > 2 {
		return errors.New("usage: vdktool detokenize [-o <file>] <image.vdk> <FILENAME> | <extracted.bas>")
	}

	raw, sourceName, err := loadTargetBytes(positional)
	if err != nil {
		return err
	}

	detokInput := raw
	if wrapper, ok := m6809.DetectWrapper(raw); ok && wrapper.Kind == m6809.WrapperEmbeddedBASIC {
		fmt.Fprintf(stderr, "Detected wrapper: %s\n", wrapper.Description)
		detokInput = extractWrappedPayload(raw, wrapper)
	}

	res, err := basic.Detokenize(detokInput)
	if err != nil {
		return fmt.Errorf("detokenize %s: %w", sourceName, err)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stderr, "warning: %s: %s\n", sourceName, w)
	}

	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(res.SourceText), 0o644); err != nil {
			return fmt.Errorf("write %q: %w", *outFile, err)
		}
		fmt.Fprintf(stdout, "wrote %d BASIC lines to %s\n", len(res.Lines), *outFile)
		return nil
	}

	_, err = io.WriteString(stdout, res.SourceText)
	return err
}

func runDisasm(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fsFlags := flag.NewFlagSet("disasm", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	outFile := fsFlags.String("o", "", "write disassembly to file instead of stdout")
	linear := fsFlags.Bool("linear", false, "use linear sweep instead of recursive-descent analysis")
	asJSON := fsFlags.Bool("json", false, "output structured JSON instead of annotated ASM")
	unwrap := fsFlags.Bool("unwrap", false, "automatically unwrap detected BASIC or relocated 6809 wrappers without prompting")
	noUnwrap := fsFlags.Bool("no-unwrap", false, "skip wrapper detection and disassemble raw binary as-is")
	loadStr := fsFlags.String("load", "", "override load address in hex (e.g. $0C00 or 0x0C00)")
	execStr := fsFlags.String("exec", "", "override entry/exec address in hex (e.g. $0C00 or 0x0C00)")
	offsetStr := fsFlags.String("offset", "", "skip N bytes from start of payload in hex/dec (useful for relocated payloads)")
	entriesStr := fsFlags.String("entry", "", "comma-separated extra hex entry addresses for recursive descent")

	positional, err := parseInterspersedFlags(fsFlags, args)
	if err != nil {
		return err
	}
	if len(positional) < 1 || len(positional) > 2 {
		return errors.New("usage: vdktool disasm [-o <file>] [--unwrap|--no-unwrap] [--linear] [--json] [--load <hex>] [--exec <hex>] [--offset <hex>] [--entry <hex,...>] <image.vdk> <FILENAME> | <extracted.bin>")
	}

	raw, sourceName, err := loadTargetBytes(positional)
	if err != nil {
		return err
	}

	opts := m6809.Options{
		Linear:     *linear,
		SourceName: sourceName,
	}

	manualOverride := *loadStr != "" || *execStr != "" || *offsetStr != "" || *entriesStr != "" || *linear
	if !*noUnwrap && !manualOverride {
		if wrapper, ok := m6809.DetectWrapper(raw); ok {
			switch wrapper.Kind {
			case m6809.WrapperEmbeddedBASIC:
				destPath := *outFile
				if destPath == "" {
					destPath = defaultBasOutPath(sourceName)
				}
				fmt.Fprintf(stderr, "Detected wrapper: %s\n", wrapper.Description)
				doDetok := *unwrap
				if !doDetok {
					doDetok = promptYesNo(stdin, stderr, fmt.Sprintf("Detokenize embedded BASIC to %q? [Y/n]: ", destPath), true)
				}
				if doDetok {
					basBytes := extractWrappedPayload(raw, wrapper)
					res, err := basic.Detokenize(basBytes)
					if err != nil {
						return fmt.Errorf("detokenize wrapped BASIC in %s: %w", sourceName, err)
					}
					for _, w := range res.Warnings {
						fmt.Fprintf(stderr, "warning: %s: %s\n", sourceName, w)
					}
					if err := os.WriteFile(destPath, []byte(res.SourceText), 0o644); err != nil {
						return fmt.Errorf("write %q: %w", destPath, err)
					}
					fmt.Fprintf(stdout, "wrote %d BASIC lines to %s\n", len(res.Lines), destPath)
					return nil
				}
			case m6809.WrapperRelocatedCode:
				fmt.Fprintf(stderr, "Detected wrapper: %s\n", wrapper.Description)
				doUnwrap := *unwrap
				if !doUnwrap {
					doUnwrap = promptYesNo(stdin, stderr, "Unwrap and disassemble the relocated 6809E payload instead of the loader stub? [Y/n]: ", true)
				}
				if doUnwrap {
					opts.PayloadOffset = wrapper.PayloadOffset
					opts.LoadAddr = wrapper.RelocLoadAddr
					opts.ExecAddr = wrapper.RelocExecAddr
				}
			}
		}
	}
	if *loadStr != "" {
		addr, err := parseHexAddr(*loadStr)
		if err != nil {
			return fmt.Errorf("invalid --load address %q: %w", *loadStr, err)
		}
		opts.LoadAddr = addr
	}
	if *execStr != "" {
		addr, err := parseHexAddr(*execStr)
		if err != nil {
			return fmt.Errorf("invalid --exec address %q: %w", *execStr, err)
		}
		opts.ExecAddr = addr
	}
	if *offsetStr != "" {
		off, err := parseHexAddr(*offsetStr)
		if err != nil {
			return fmt.Errorf("invalid --offset %q: %w", *offsetStr, err)
		}
		opts.PayloadOffset = int(off)
	}
	if *entriesStr != "" {
		for _, tok := range strings.Split(*entriesStr, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			addr, err := parseHexAddr(tok)
			if err != nil {
				return fmt.Errorf("invalid --entry address %q: %w", tok, err)
			}
			opts.ExtraEntries = append(opts.ExtraEntries, addr)
		}
	}

	analysis, err := m6809.AnalyzeDragonDOS(raw, opts)
	if err != nil {
		return fmt.Errorf("disasm %s: %w", sourceName, err)
	}

	var output string
	if *asJSON {
		output, err = analysis.FormatJSON()
		if err != nil {
			return err
		}
	} else {
		output = analysis.FormatASM()
	}

	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(output), 0o644); err != nil {
			return fmt.Errorf("write %q: %w", *outFile, err)
		}
		fmt.Fprintf(stdout, "wrote disassembly (%d instructions, %d subroutines) to %s\n",
			analysis.InstCount, len(analysis.Subroutines), *outFile)
		return nil
	}

	_, err = io.WriteString(stdout, output)
	return err
}

// loadTargetBytes reads either a file inside a VDK image (2 positional args)
// or a standalone extracted file on the host filesystem (1 positional arg).
func loadTargetBytes(positional []string) ([]byte, string, error) {
	if len(positional) == 1 {
		data, err := os.ReadFile(positional[0])
		if err != nil {
			return nil, "", err
		}
		return data, filepath.Base(positional[0]), nil
	}

	imagePath := positional[0]
	targetName := strings.ToUpper(strings.TrimSpace(positional[1]))

	disk, err := vdk.Open(imagePath)
	if err != nil {
		return nil, "", err
	}
	ddos, err := dragondos.Open(disk)
	if err != nil {
		return nil, "", err
	}
	files, err := ddos.List(true)
	if err != nil {
		return nil, "", err
	}
	for _, f := range files {
		if strings.ToUpper(f.FullName) == targetName {
			data, err := ddos.ReadFile(f, false)
			if err != nil {
				return nil, "", err
			}
			return data, f.FullName, nil
		}
	}
	return nil, "", fmt.Errorf("file %q not found in %s", positional[1], imagePath)
}

func writeOutputFile(path string, data []byte, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("output file %q already exists (use --force to overwrite)", path)
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write %q: %w", path, err)
	}
	return nil
}

func parseHexAddr(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "$")
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	v, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		return 0, err
	}
	return uint16(v), nil
}

func extractWrappedPayload(raw []byte, wrapper *m6809.WrapperInfo) []byte {
	payload := raw
	if hdr, ok := dragondos.ParseFileHeader(raw); ok {
		payload = raw[dragondos.DragonDOSHeaderLength:]
		if int(hdr.Length) <= len(payload) {
			payload = payload[:hdr.Length]
		}
	}
	start := wrapper.PayloadOffset
	end := start + wrapper.PayloadLength
	if start > len(payload) {
		return nil
	}
	if end > len(payload) {
		end = len(payload)
	}
	return payload[start:end]
}

func defaultBasOutPath(sourceName string) string {
	base := filepath.Base(sourceName)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" {
		stem = "output"
	}
	return stem + ".bas.txt"
}

func promptYesNo(stdin io.Reader, stderr io.Writer, prompt string, defaultYes bool) bool {
	fmt.Fprint(stderr, prompt)
	if stdin == nil {
		return defaultYes
	}
	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		// Non-interactive EOF: avoid unexpected file writes; fall back to false when no answer was provided.
		fmt.Fprintln(stderr)
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans == "" {
		return defaultYes
	}
	return ans == "y" || ans == "yes"
}

func formatSourceID(id uint8) string {
	if id >= 32 && id <= 126 {
		return fmt.Sprintf("'%c' (0x%02X)", id, id)
	}
	return fmt.Sprintf("0x%02X", id)
}

func formatEntryFlags(f dragondos.FileEntry) string {
	var parts []string
	if f.Protected {
		parts = append(parts, "P")
	}
	if f.Deleted {
		parts = append(parts, "DEL")
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

func sanitizeFilename(name string, slot int) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r < 32 || r == 127:
			b.WriteByte('_')
		case strings.ContainsRune(`<>:"/\|?*`, r):
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	s := strings.Trim(b.String(), ". ")
	if s == "" || s == "." || s == ".." {
		return fmt.Sprintf("file_%03d.bin", slot)
	}
	return s
}

// parseInterspersedFlags allows flags to appear before or after positional arguments
// (e.g. both "extract -o out disk.vdk" and "extract disk.vdk -o out").
func parseInterspersedFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	remaining := args
	for len(remaining) > 0 {
		if err := fs.Parse(remaining); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		if rest[0] == "--" {
			positional = append(positional, rest[1:]...)
			break
		}
		positional = append(positional, rest[0])
		remaining = rest[1:]
	}
	return positional, nil
}

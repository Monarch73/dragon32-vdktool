package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDisasmPromptsAndDetokenizesWrappedBASIC(t *testing.T) {
	questBin := `c:\work\agent-coding\quest\extracted\QUEST.BIN`
	if _, err := os.Stat(questBin); err != nil {
		t.Skip("QUEST.BIN not present")
	}

	tmpDir := t.TempDir()
	outBas := filepath.Join(tmpDir, "QUEST.bas.txt")

	// Simulate user pressing "y\n" to the wrapper prompt
	var stdout, stderr bytes.Buffer
	err := run([]string{"disasm", questBin, "-o", outBas}, strings.NewReader("y\n"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("run failed: %v\nstderr: %s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Detected wrapper:") || !strings.Contains(stderr.String(), "Detokenize embedded BASIC") {
		t.Errorf("expected wrapper prompt on stderr, got: %s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "wrote 233 BASIC lines") {
		t.Errorf("expected 233 BASIC lines message, got: %s", stdout.String())
	}
	content, err := os.ReadFile(outBas)
	if err != nil {
		t.Fatalf("failed to read detokenized output: %v", err)
	}
	if !strings.Contains(string(content), "SIEGE TOWERS") {
		t.Errorf("detokenized output missing expected QUEST content")
	}

	// Simulate user answering "n\n" -> falls through to 6809E disassembly
	stdout.Reset()
	stderr.Reset()
	err = run([]string{"disasm", questBin}, strings.NewReader("n\n"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("run (answer n) failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "entry_0C00:") || !strings.Contains(stdout.String(), "FDC_LATCH") {
		t.Errorf("expected 6809E disassembly when user declines detokenization, got:\n%s", stdout.String()[:min(300, stdout.Len())])
	}
}

package vdk

import (
	"encoding/binary"
	"testing"
)

func buildTestVDK(cyls, heads int, diskName string, truncateBy int) []byte {
	headerLen := MinHeaderSize + len(diskName)
	payloadLen := cyls * heads * SectorsPerTrack * SectorSize
	if truncateBy > 0 && truncateBy < payloadLen {
		payloadLen -= truncateBy
	}
	buf := make([]byte, headerLen+payloadLen)
	buf[0] = 'd'
	buf[1] = 'k'
	binary.LittleEndian.PutUint16(buf[2:4], uint16(headerLen))
	buf[4] = 0x10
	buf[5] = 0x10
	buf[6] = 'X'
	buf[7] = 0x01
	buf[8] = byte(cyls)
	buf[9] = byte(heads)
	buf[10] = 0x01 // write protect
	buf[11] = byte(len(diskName) << 3)
	copy(buf[MinHeaderSize:], diskName)
	return buf
}

func TestParseValidAndReadCHSAndLSN(t *testing.T) {
	raw := buildTestVDK(40, 2, "TESTDISK", 0)
	// Write sentinel bytes to cyl 20, head 1, sector 3 -> LSN = (20*2 + 1)*18 + 2 = 740
	lsn := (20*2+1)*SectorsPerTrack + 2
	headerLen := MinHeaderSize + len("TESTDISK")
	raw[headerLen+lsn*SectorSize] = 0xDE
	raw[headerLen+lsn*SectorSize+255] = 0xAD

	disk, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if disk.Header.Cylinders != 40 || disk.Header.Heads != 2 {
		t.Fatalf("unexpected geometry: %+v", disk.Header)
	}
	if !disk.Header.WriteProtect {
		t.Errorf("expected WriteProtect=true")
	}
	if disk.Header.DiskName != "TESTDISK" {
		t.Errorf("got DiskName=%q, want TESTDISK", disk.Header.DiskName)
	}
	if disk.Truncated {
		t.Errorf("expected Truncated=false")
	}

	sec, err := disk.ReadCHS(20, 1, 3)
	if err != nil {
		t.Fatalf("ReadCHS failed: %v", err)
	}
	if sec[0] != 0xDE || sec[255] != 0xAD {
		t.Fatalf("unexpected sector bytes: [0]=0x%02x [255]=0x%02x", sec[0], sec[255])
	}

	sec2, err := disk.ReadLSN(lsn)
	if err != nil {
		t.Fatalf("ReadLSN failed: %v", err)
	}
	if sec2[0] != 0xDE || sec2[255] != 0xAD {
		t.Fatalf("ReadLSN mismatch")
	}
}

func TestParseTruncatedZeroPads(t *testing.T) {
	raw := buildTestVDK(40, 1, "", 512)
	disk, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !disk.Truncated {
		t.Fatalf("expected Truncated=true")
	}
	sec, err := disk.ReadLSN(disk.TotalSectors() - 1)
	if err != nil {
		t.Fatalf("ReadLSN on padded tail failed: %v", err)
	}
	for i, b := range sec {
		if b != 0 {
			t.Fatalf("expected zero-padded byte at %d, got 0x%02x", i, b)
		}
	}
}

func TestParseRejectsInvalidHeaders(t *testing.T) {
	cases := []struct {
		name   string
		mutate func([]byte)
	}{
		{"bad magic", func(b []byte) { b[0] = 'x' }},
		{"header too small", func(b []byte) { binary.LittleEndian.PutUint16(b[2:4], 8) }},
		{"compat version too high", func(b []byte) { b[5] = 0x11 }},
		{"compressed", func(b []byte) { b[11] |= 0x01 }},
		{"zero cylinders", func(b []byte) { b[8] = 0 }},
		{"invalid heads", func(b []byte) { b[9] = 3 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildTestVDK(40, 1, "", 0)
			tc.mutate(raw)
			if _, err := Parse(raw); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

package dragondos

import (
	"bytes"
	"encoding/binary"
	"testing"

	"vdktool/internal/vdk"
)

func makeSyntheticDisk(t *testing.T, cyls, heads int) []byte {
	t.Helper()
	headerLen := vdk.MinHeaderSize
	payloadLen := cyls * heads * vdk.SectorsPerTrack * vdk.SectorSize
	raw := make([]byte, headerLen+payloadLen)
	raw[0] = 'd'
	raw[1] = 'k'
	binary.LittleEndian.PutUint16(raw[2:4], uint16(headerLen))
	raw[4] = 0x10
	raw[5] = 0x10
	raw[6] = 'X'
	raw[8] = byte(cyls)
	raw[9] = byte(heads)

	// Initialize Track 20 Sector 1 geometry & bitmap (all free = 0xFF).
	t20s1 := lsnOffset(headerLen, 20*heads*vdk.SectorsPerTrack)
	for i := 0; i < BitmapBytesPerSector; i++ {
		raw[t20s1+i] = 0xFF
	}
	spt := byte(heads * vdk.SectorsPerTrack)
	raw[t20s1+0xFC] = byte(cyls)
	raw[t20s1+0xFD] = spt
	raw[t20s1+0xFE] = ^byte(cyls)
	raw[t20s1+0xFF] = ^spt

	return raw
}

func lsnOffset(headerLen, lsn int) int {
	return headerLen + lsn*vdk.SectorSize
}

func dirEntryOffset(headerLen, heads, slot int) int {
	secIdx := slot / EntriesPerSector
	inSec := slot % EntriesPerSector
	lsn := 20*heads*vdk.SectorsPerTrack + (DirFirstSector - 1) + secIdx
	return lsnOffset(headerLen, lsn) + inSec*EntrySize
}

func TestListAndExtractFragmentedWithContinuation(t *testing.T) {
	raw := makeSyntheticDisk(t, 40, 2) // double-sided 40-track
	hdrLen := vdk.MinHeaderSize

	// Build a 6-sector binary file spread across 5 non-contiguous extents
	// (4 in primary entry 0, 1 in continuation entry 2), with a 9-byte DragonDOS header.
	payload := make([]byte, 5*256+42-DragonDOSHeaderLength)
	for i := range payload {
		payload[i] = byte((i * 7) & 0xFF)
	}
	fullFile := make([]byte, 0, len(payload)+DragonDOSHeaderLength)
	fullFile = append(fullFile, 0x55, byte(FileTypeBinary), 0x10, 0x00)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)))
	fullFile = append(fullFile, lenBuf[:]...)
	fullFile = append(fullFile, 0x10, 0x00, 0xAA)
	fullFile = append(fullFile, payload...)

	// Place the 6 sectors across LSNs: [10], [25, 26], [40], [55], [80]
	extents := []Extent{
		{StartLSN: 10, Count: 1},
		{StartLSN: 25, Count: 2},
		{StartLSN: 40, Count: 1},
		{StartLSN: 55, Count: 1},
		{StartLSN: 80, Count: 1},
	}
	pos := 0
	for _, e := range extents {
		for s := 0; s < e.Count; s++ {
			off := lsnOffset(hdrLen, e.StartLSN+s)
			end := pos + vdk.SectorSize
			if end > len(fullFile) {
				end = len(fullFile)
			}
			copy(raw[off:], fullFile[pos:end])
			pos = end
		}
	}

	// Primary entry 0: BIGGAME.BIN, protected + continued -> continuation entry 2
	e0 := dirEntryOffset(hdrLen, 2, 0)
	raw[e0] = FlagProtected | FlagContinued
	copy(raw[e0+1:e0+9], "BIGGAME\x00")
	copy(raw[e0+9:e0+12], "BIN")
	for i := 0; i < 4; i++ {
		boff := e0 + 0x0C + i*3
		binary.BigEndian.PutUint16(raw[boff:boff+2], uint16(extents[i].StartLSN))
		raw[boff+2] = byte(extents[i].Count)
	}
	raw[e0+0x18] = 2 // continuation slot

	// Entry 1: deleted file OLD.DAT
	e1 := dirEntryOffset(hdrLen, 2, 1)
	raw[e1] = FlagDeleted
	copy(raw[e1+1:e1+9], "OLD     ")
	copy(raw[e1+9:e1+12], "DAT")
	binary.BigEndian.PutUint16(raw[e1+0x0C:e1+0x0E], 100)
	raw[e1+0x0E] = 1
	raw[e1+0x18] = 5
	copy(raw[lsnOffset(hdrLen, 100):], "HELLO")

	// Entry 2: continuation block for entry 0
	e2 := dirEntryOffset(hdrLen, 2, 2)
	raw[e2] = FlagContinuation
	binary.BigEndian.PutUint16(raw[e2+1:e2+3], uint16(extents[4].StartLSN))
	raw[e2+3] = byte(extents[4].Count)
	raw[e2+0x18] = 42 // last sector bytes

	// Entry 3: end-of-directory marker
	e3 := dirEntryOffset(hdrLen, 2, 3)
	raw[e3] = FlagEndOfDir

	disk, err := vdk.Parse(raw)
	if err != nil {
		t.Fatalf("vdk.Parse failed: %v", err)
	}
	fs, err := Open(disk)
	if err != nil {
		t.Fatalf("dragondos.Open failed: %v", err)
	}
	if !fs.VolumeInfo().ValidGeometry {
		t.Fatalf("expected valid geometry, got warning: %s", fs.VolumeInfo().GeometryWarning)
	}

	files, err := fs.List(false)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("expected 1 active file, got %d", len(files))
	}
	f := files[0]
	if f.FullName != "BIGGAME.BIN" || !f.Protected || f.TotalSectors != 6 || f.Size != len(fullFile) {
		t.Fatalf("unexpected entry: %+v", f)
	}
	if f.Header == nil || f.Header.Type != FileTypeBinary || f.Header.LoadAddress != 0x1000 || f.Header.ExecAddress != 0x1000 {
		t.Fatalf("unexpected header: %+v", f.Header)
	}

	gotRaw, err := fs.ReadFile(f, false)
	if err != nil {
		t.Fatalf("ReadFile raw failed: %v", err)
	}
	if !bytes.Equal(gotRaw, fullFile) {
		t.Fatalf("raw file mismatch: got %d bytes, want %d", len(gotRaw), len(fullFile))
	}

	gotStripped, err := fs.ReadFile(f, true)
	if err != nil {
		t.Fatalf("ReadFile stripped failed: %v", err)
	}
	if !bytes.Equal(gotStripped, payload) {
		t.Fatalf("stripped payload mismatch: got %d bytes, want %d", len(gotStripped), len(payload))
	}

	allFiles, err := fs.List(true)
	if err != nil {
		t.Fatalf("List(true) failed: %v", err)
	}
	if len(allFiles) != 2 || !allFiles[1].Deleted || allFiles[1].FullName != "OLD.DAT" {
		t.Fatalf("expected deleted OLD.DAT with includeDeleted=true, got %+v", allFiles)
	}
}

func TestInvalidGeometryRejected(t *testing.T) {
	raw := makeSyntheticDisk(t, 40, 1)
	// Corrupt geometry checksum
	t20s1 := lsnOffset(vdk.MinHeaderSize, 20*vdk.SectorsPerTrack)
	raw[t20s1+0xFE] = 0x00

	disk, err := vdk.Parse(raw)
	if err != nil {
		t.Fatalf("vdk.Parse failed: %v", err)
	}
	fs, err := Open(disk)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if fs.VolumeInfo().ValidGeometry {
		t.Fatalf("expected ValidGeometry=false")
	}
	if _, err := fs.List(false); err == nil {
		t.Fatalf("expected List to error on non-DragonDOS disk")
	}
}

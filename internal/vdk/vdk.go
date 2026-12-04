// Package vdk reads Dragon 32/64 VDK virtual floppy disk images.
//
// The format matches XRoar's vdisk_load_vdk() implementation (src/vdisk.c):
// a little-endian header starting with magic "dk" followed by raw 256-byte
// sectors ordered by (cylinder, head, sector 1..18).
package vdk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	// MinHeaderSize is the minimum size in bytes of a VDK header.
	MinHeaderSize = 12
	// SectorsPerTrack is fixed to 18 in the VDK format.
	SectorsPerTrack = 18
	// SectorSize is fixed to 256 bytes (128 << 1) in the VDK format.
	SectorSize = 256
	// MaxCompatVersion is the highest VDK backwards-compatibility version supported.
	MaxCompatVersion = 0x10
)

// Header holds parsed metadata from a VDK file header.
type Header struct {
	HeaderLength  uint16
	Version       uint8
	CompatVersion uint8
	SourceID      uint8
	SourceVersion uint8
	Cylinders     int
	Heads         int
	Flags         uint8
	WriteProtect  bool
	Compression   uint8
	NameLength    int
	DiskName      string
	Extra         []byte
}

// Disk represents an opened VDK virtual floppy disk image.
type Disk struct {
	Header    Header
	FileSize  int64
	Truncated bool
	data      []byte // raw sector payload (padded to full geometry)
}

// Open reads and parses a VDK disk image from disk.
func Open(path string) (*Disk, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read vdk %q: %w", path, err)
	}
	return Parse(raw)
}

// Parse decodes a VDK disk image from an in-memory byte slice.
func Parse(raw []byte) (*Disk, error) {
	if len(raw) < MinHeaderSize {
		return nil, fmt.Errorf("vdk file too short (%d bytes, need at least %d)", len(raw), MinHeaderSize)
	}
	if raw[0] != 'd' || raw[1] != 'k' {
		return nil, fmt.Errorf("invalid vdk magic %q (expected \"dk\")", string(raw[0:2]))
	}

	headerLen := binary.LittleEndian.Uint16(raw[2:4])
	if int(headerLen) < MinHeaderSize {
		return nil, fmt.Errorf("invalid vdk header length %d (minimum %d)", headerLen, MinHeaderSize)
	}
	if int(headerLen) > len(raw) {
		return nil, fmt.Errorf("vdk header length %d exceeds file size %d", headerLen, len(raw))
	}

	compatVersion := raw[5]
	if compatVersion > MaxCompatVersion {
		return nil, fmt.Errorf("unsupported vdk backwards-compatibility version 0x%02x", compatVersion)
	}

	compression := raw[11] & 0x07
	if compression != 0 {
		return nil, fmt.Errorf("compressed vdk images are not supported (compression flags=0x%x)", compression)
	}

	ncyls := int(raw[8])
	nheads := int(raw[9])
	if ncyls <= 0 || nheads <= 0 || nheads > 2 {
		return nil, fmt.Errorf("invalid vdk geometry: %d cylinders, %d heads", ncyls, nheads)
	}

	extraLen := int(headerLen) - MinHeaderSize
	var extra []byte
	if extraLen > 0 {
		extra = make([]byte, extraLen)
		copy(extra, raw[MinHeaderSize:headerLen])
	}

	nameLen := int(raw[11] >> 3)
	diskName := ""
	if nameLen > 0 && len(extra) > 0 {
		n := nameLen
		if n > len(extra) {
			n = len(extra)
		}
		diskName = strings.TrimRight(string(extra[:n]), "\x00 ")
	}

	hdr := Header{
		HeaderLength:  headerLen,
		Version:       raw[4],
		CompatVersion: compatVersion,
		SourceID:      raw[6],
		SourceVersion: raw[7],
		Cylinders:     ncyls,
		Heads:         nheads,
		Flags:         raw[10],
		WriteProtect:  (raw[10] & 0x01) != 0,
		Compression:   compression,
		NameLength:    nameLen,
		DiskName:      diskName,
		Extra:         extra,
	}

	expectedPayload := ncyls * nheads * SectorsPerTrack * SectorSize
	payload := raw[headerLen:]
	truncated := len(payload) < expectedPayload

	// Zero-pad truncated images to full geometry, matching XRoar's vdisk_load_vdk().
	buf := make([]byte, expectedPayload)
	copy(buf, payload)

	return &Disk{
		Header:    hdr,
		FileSize:  int64(len(raw)),
		Truncated: truncated,
		data:      buf,
	}, nil
}

// TotalSectors returns the total number of 256-byte sectors on the disk.
func (d *Disk) TotalSectors() int {
	return d.Header.Cylinders * d.Header.Heads * SectorsPerTrack
}

// ReadCHS reads a single 256-byte sector using 0-based cylinder/head and 1-based sector (1..18).
func (d *Disk) ReadCHS(cyl, head, sector int) ([]byte, error) {
	if cyl < 0 || cyl >= d.Header.Cylinders {
		return nil, fmt.Errorf("cylinder %d out of range [0, %d)", cyl, d.Header.Cylinders)
	}
	if head < 0 || head >= d.Header.Heads {
		return nil, fmt.Errorf("head %d out of range [0, %d)", head, d.Header.Heads)
	}
	if sector < 1 || sector > SectorsPerTrack {
		return nil, fmt.Errorf("sector %d out of range [1, %d]", sector, SectorsPerTrack)
	}
	lsn := (cyl*d.Header.Heads+head)*SectorsPerTrack + (sector - 1)
	return d.ReadLSN(lsn)
}

// ReadLSN reads a single 256-byte sector by 0-based Logical Sector Number.
func (d *Disk) ReadLSN(lsn int) ([]byte, error) {
	if d == nil {
		return nil, errors.New("nil disk")
	}
	total := d.TotalSectors()
	if lsn < 0 || lsn >= total {
		return nil, fmt.Errorf("lsn %d out of range [0, %d)", lsn, total)
	}
	offset := lsn * SectorSize
	out := make([]byte, SectorSize)
	copy(out, d.data[offset:offset+SectorSize])
	return out, nil
}

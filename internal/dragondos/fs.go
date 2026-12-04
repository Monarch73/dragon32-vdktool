// Package dragondos implements read-only parsing and file extraction for the
// Dragon 32/64 DragonDOS filesystem stored on a VDK virtual disk image.
package dragondos

import (
	"encoding/binary"
	"fmt"
	"strings"

	"vdktool/internal/vdk"
)

const (
	DirectoryTrack        = 20
	BitmapSector1         = 1
	BitmapSector2         = 2
	DirFirstSector        = 3
	DirLastSector         = 18
	DirSectorCount        = DirLastSector - DirFirstSector + 1 // 16 sectors
	EntriesPerSector      = 10
	EntrySize             = 25
	MaxDirectoryEntries   = DirSectorCount * EntriesPerSector // 160 entries
	BitmapBytesPerSector  = 180                               // 180 * 8 = 1440 sectors
	DragonDOSHeaderLength = 9
)

// Directory entry flag bits (byte 0x00 of a 25-byte directory entry).
const (
	FlagContinuation uint8 = 0x01 // Bit 0: entry is a continuation block
	FlagProtected    uint8 = 0x02 // Bit 1: file is write-protected
	FlagEndOfDir     uint8 = 0x08 // Bit 3: end of directory table
	FlagContinued    uint8 = 0x20 // Bit 5: byte 0x18 holds next continuation entry index
	FlagDeleted      uint8 = 0x80 // Bit 7: entry is deleted / free for reuse
)

// FileType represents the DragonDOS 9-byte in-file header type code.
type FileType uint8

const (
	FileTypeBASIC  FileType = 0x01
	FileTypeBinary FileType = 0x02
)

func (ft FileType) String() string {
	switch ft {
	case FileTypeBASIC:
		return "BASIC"
	case FileTypeBinary:
		return "BIN"
	default:
		return fmt.Sprintf("0x%02X", uint8(ft))
	}
}

// FileHeader represents the optional 9-byte DragonDOS file header ($55 ... $AA).
type FileHeader struct {
	Type        FileType
	LoadAddress uint16
	Length      uint16
	ExecAddress uint16
}

// Extent is a contiguous run of Logical Sector Numbers belonging to a file.
type Extent struct {
	StartLSN int
	Count    int
}

// VolumeInfo summarizes DragonDOS Track 20 geometry and allocation bitmap status.
type VolumeInfo struct {
	ValidGeometry   bool
	Tracks          int
	SectorsPerTrack int
	Heads           int
	TotalSectors    int
	FreeSectors     int
	UsedSectors     int
	GeometryWarning string
}

// FileEntry represents a parsed file from the DragonDOS directory.
type FileEntry struct {
	Index           int
	Name            string
	Ext             string
	FullName        string
	Flags           uint8
	Deleted         bool
	Protected       bool
	Extents         []Extent
	TotalSectors    int
	LastSectorBytes int
	Size            int
	Header          *FileHeader
	Warnings        []string
}

// FS provides read-only DragonDOS filesystem access over a VDK disk.
type FS struct {
	disk    *vdk.Disk
	volInfo VolumeInfo
	rawDir  [MaxDirectoryEntries][EntrySize]byte
}

// Open mounts a DragonDOS filesystem from an opened VDK disk image.
func Open(disk *vdk.Disk) (*FS, error) {
	if disk == nil {
		return nil, fmt.Errorf("nil disk")
	}
	if disk.Header.Cylinders <= DirectoryTrack {
		return nil, fmt.Errorf("disk has only %d cylinders; DragonDOS requires directory track %d", disk.Header.Cylinders, DirectoryTrack)
	}

	sec1, err := disk.ReadCHS(DirectoryTrack, 0, BitmapSector1)
	if err != nil {
		return nil, fmt.Errorf("read Track %d Sector %d: %w", DirectoryTrack, BitmapSector1, err)
	}
	sec2, err := disk.ReadCHS(DirectoryTrack, 0, BitmapSector2)
	if err != nil {
		return nil, fmt.Errorf("read Track %d Sector %d: %w", DirectoryTrack, BitmapSector2, err)
	}

	vol := parseVolumeInfo(disk, sec1, sec2)

	fs := &FS{
		disk:    disk,
		volInfo: vol,
	}

	slot := 0
	for secNum := DirFirstSector; secNum <= DirLastSector; secNum++ {
		sec, err := disk.ReadCHS(DirectoryTrack, 0, secNum)
		if err != nil {
			return nil, fmt.Errorf("read directory Track %d Sector %d: %w", DirectoryTrack, secNum, err)
		}
		for i := 0; i < EntriesPerSector; i++ {
			off := i * EntrySize
			copy(fs.rawDir[slot][:], sec[off:off+EntrySize])
			slot++
		}
	}

	return fs, nil
}

// VolumeInfo returns the parsed Track 20 geometry and allocation statistics.
func (fs *FS) VolumeInfo() VolumeInfo {
	return fs.volInfo
}

func parseVolumeInfo(disk *vdk.Disk, sec1, sec2 []byte) VolumeInfo {
	tracks := int(sec1[0xFC])
	spt := int(sec1[0xFD])
	tracksComp := sec1[0xFE]
	sptComp := sec1[0xFF]

	validCheck := (sec1[0xFC]^tracksComp) == 0xFF && (sec1[0xFD]^sptComp) == 0xFF
	validGeom := validCheck && tracks > 0 && (spt == 18 || spt == 36)

	info := VolumeInfo{
		ValidGeometry:   validGeom,
		Tracks:          tracks,
		SectorsPerTrack: spt,
		TotalSectors:    disk.TotalSectors(),
	}

	if !validGeom {
		info.GeometryWarning = fmt.Sprintf(
			"Track 20 geometry signature invalid (0xFC..0xFF = %02X %02X %02X %02X); image may not be a standard DragonDOS disk",
			sec1[0xFC], sec1[0xFD], sec1[0xFE], sec1[0xFF],
		)
		return info
	}

	info.Heads = spt / vdk.SectorsPerTrack
	info.TotalSectors = tracks * spt

	if tracks != disk.Header.Cylinders || info.Heads != disk.Header.Heads {
		info.GeometryWarning = fmt.Sprintf(
			"Track 20 geometry (%dC %dH) differs from VDK header (%dC %dH)",
			tracks, info.Heads, disk.Header.Cylinders, disk.Header.Heads,
		)
	}

	// Count free sectors from the DragonDOS allocation bitmap (1 = free, 0 = used).
	maxBitmapSectors := info.TotalSectors
	if maxBitmapSectors > BitmapBytesPerSector*8*2 {
		maxBitmapSectors = BitmapBytesPerSector * 8 * 2
	}
	freeCount := 0
	for lsn := 0; lsn < maxBitmapSectors; lsn++ {
		var b byte
		if lsn < BitmapBytesPerSector*8 {
			b = sec1[lsn/8]
		} else {
			rel := lsn - BitmapBytesPerSector*8
			b = sec2[rel/8]
		}
		if (b & (1 << uint(lsn%8))) != 0 {
			freeCount++
		}
	}
	info.FreeSectors = freeCount
	info.UsedSectors = maxBitmapSectors - freeCount
	return info
}

// List returns directory entries. If includeDeleted is false, deleted slots are omitted.
func (fs *FS) List(includeDeleted bool) ([]FileEntry, error) {
	if !fs.volInfo.ValidGeometry {
		return nil, fmt.Errorf("%s", fs.volInfo.GeometryWarning)
	}

	var files []FileEntry
	for idx := 0; idx < MaxDirectoryEntries; idx++ {
		raw := fs.rawDir[idx]
		flags := raw[0]

		if (flags & FlagEndOfDir) != 0 {
			break
		}
		if (flags & FlagContinuation) != 0 {
			continue
		}

		deleted := (flags & FlagDeleted) != 0
		if deleted && !includeDeleted {
			continue
		}

		name := cleanField(raw[1:9])
		ext := cleanField(raw[9:12])
		if name == "" && ext == "" {
			continue
		}

		fullName := name
		if ext != "" {
			fullName = name + "." + ext
		}

		entry := FileEntry{
			Index:     idx,
			Name:      name,
			Ext:       ext,
			FullName:  fullName,
			Flags:     flags,
			Deleted:   deleted,
			Protected: (flags & FlagProtected) != 0,
		}

		// Collect extents from primary entry (4 blocks at offsets 0x0C..0x17).
		entry.Extents = appendExtents(entry.Extents, raw[0x0C:0x18], 4)

		// Follow any continuation chain.
		curRaw := raw
		curFlags := flags
		visited := map[int]bool{idx: true}
		for (curFlags & FlagContinued) != 0 {
			nextIdx := int(curRaw[0x18])
			if nextIdx < 0 || nextIdx >= MaxDirectoryEntries {
				entry.Warnings = append(entry.Warnings, fmt.Sprintf("invalid continuation entry index %d", nextIdx))
				break
			}
			if visited[nextIdx] {
				entry.Warnings = append(entry.Warnings, fmt.Sprintf("cycle detected at continuation entry %d", nextIdx))
				break
			}
			visited[nextIdx] = true
			nextRaw := fs.rawDir[nextIdx]
			if (nextRaw[0] & FlagContinuation) == 0 {
				entry.Warnings = append(entry.Warnings, fmt.Sprintf("entry %d referenced as continuation lacks continuation flag (0x%02X)", nextIdx, nextRaw[0]))
			}
			entry.Extents = appendExtents(entry.Extents, nextRaw[0x01:0x16], 7)
			curRaw = nextRaw
			curFlags = nextRaw[0]
		}

		entry.LastSectorBytes = int(curRaw[0x18])
		for _, ext := range entry.Extents {
			entry.TotalSectors += ext.Count
		}

		if entry.TotalSectors == 0 {
			entry.Size = 0
		} else if entry.LastSectorBytes == 0 {
			entry.Size = entry.TotalSectors * vdk.SectorSize
		} else {
			entry.Size = (entry.TotalSectors-1)*vdk.SectorSize + entry.LastSectorBytes
		}

		// Inspect the first sector for an optional 9-byte DragonDOS file header.
		if entry.TotalSectors > 0 {
			firstLSN := entry.Extents[0].StartLSN
			if sec, err := fs.disk.ReadLSN(firstLSN); err == nil {
				if hdr, ok := ParseFileHeader(sec); ok {
					entry.Header = &hdr
					expectedWithHeader := int(hdr.Length) + DragonDOSHeaderLength
					if entry.LastSectorBytes == 0 && expectedWithHeader == (entry.TotalSectors-1)*vdk.SectorSize {
						// Some DragonDOS versions leave a trailing empty sector with lastSectorBytes=0.
						entry.Size = expectedWithHeader
					} else if expectedWithHeader != entry.Size && !entry.Deleted {
						entry.Warnings = append(entry.Warnings, fmt.Sprintf("header length (%d+9=%d) differs from directory size (%d)", hdr.Length, expectedWithHeader, entry.Size))
					}
				}
			} else {
				entry.Warnings = append(entry.Warnings, fmt.Sprintf("unreadable starting sector LSN %d: %v", firstLSN, err))
			}
		}

		files = append(files, entry)
	}

	return files, nil
}

// ReadFile reads and reassembles the full byte contents of a directory entry.
// When stripHeader is true and a valid 9-byte DragonDOS header is present, the
// 9-byte header is removed and the payload is trimmed to the header's length.
func (fs *FS) ReadFile(entry FileEntry, stripHeader bool) ([]byte, error) {
	if entry.TotalSectors == 0 || entry.Size == 0 {
		return []byte{}, nil
	}

	buf := make([]byte, 0, entry.TotalSectors*vdk.SectorSize)
	for _, extent := range entry.Extents {
		for s := 0; s < extent.Count; s++ {
			lsn := extent.StartLSN + s
			sec, err := fs.disk.ReadLSN(lsn)
			if err != nil {
				return nil, fmt.Errorf("read %s LSN %d: %w", entry.FullName, lsn, err)
			}
			buf = append(buf, sec...)
		}
	}

	if entry.Size < len(buf) {
		buf = buf[:entry.Size]
	}

	if stripHeader {
		if hdr, ok := ParseFileHeader(buf); ok {
			payload := buf[DragonDOSHeaderLength:]
			if int(hdr.Length) <= len(payload) {
				return payload[:hdr.Length], nil
			}
			return payload, nil
		}
	}

	return buf, nil
}

// ParseFileHeader checks whether data starts with a valid 9-byte DragonDOS file header ($55 ... $AA).
func ParseFileHeader(data []byte) (FileHeader, bool) {
	if len(data) < DragonDOSHeaderLength {
		return FileHeader{}, false
	}
	if data[0] != 0x55 || data[8] != 0xAA {
		return FileHeader{}, false
	}
	ftype := FileType(data[1])
	if ftype != FileTypeBASIC && ftype != FileTypeBinary {
		return FileHeader{}, false
	}
	return FileHeader{
		Type:        ftype,
		LoadAddress: binary.BigEndian.Uint16(data[2:4]),
		Length:      binary.BigEndian.Uint16(data[4:6]),
		ExecAddress: binary.BigEndian.Uint16(data[6:8]),
	}, true
}

func appendExtents(dst []Extent, blockBytes []byte, maxBlocks int) []Extent {
	for i := 0; i < maxBlocks; i++ {
		off := i * 3
		startLSN := int(binary.BigEndian.Uint16(blockBytes[off : off+2]))
		count := int(blockBytes[off+2])
		if count == 0 {
			continue
		}
		dst = append(dst, Extent{StartLSN: startLSN, Count: count})
	}
	return dst
}

func cleanField(b []byte) string {
	// Trim trailing NULs and spaces; stop at first NUL if present.
	s := string(b)
	if idx := strings.IndexByte(s, 0); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimRight(s, " ")
}

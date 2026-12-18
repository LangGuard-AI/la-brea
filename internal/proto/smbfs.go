package proto

import (
	"encoding/binary"
	"time"
	"unicode/utf16"
)

// SMB2 file-share replies: what the core needs to serve a share's folders and files.

// DirEntry is one file or folder as SMB2 describes it.
type DirEntry struct {
	Name  string
	Dir   bool
	Size  int64
	MTime time.Time
	ID    uint64 // file index, stable per path
	Pipe  bool
}

func (e DirEntry) attrs() uint32 {
	switch {
	case e.Dir:
		return 0x10 // FILE_ATTRIBUTE_DIRECTORY
	case e.Pipe:
		return 0x80 // FILE_ATTRIBUTE_NORMAL
	}
	return 0x20 // FILE_ATTRIBUTE_ARCHIVE
}

func (e DirEntry) alloc() int64 {
	if e.Dir {
		return 0
	}
	return (e.Size + 4095) &^ 4095
}

func u16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// times writes creation, last access, last write and change time at b.
func (e DirEntry) times(b []byte) {
	t := filetime(e.MTime)
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(b[8*i:], t)
	}
}

// dirNameAt is where the file name starts in each FILE_*_DIRECTORY_INFORMATION class.
var dirNameAt = map[byte]int{0x01: 64, 0x02: 68, 0x03: 94, 0x25: 104, 0x26: 80, 0x0c: 12}

// DirClass reports whether QUERY_DIRECTORY supports the information class.
func DirClass(c byte) bool { _, ok := dirNameAt[c]; return ok }

// EncodeDir packs entries into a QUERY_DIRECTORY buffer of at most max bytes; n is how many fit.
func EncodeDir(class byte, es []DirEntry, max int) (buf []byte, n int) {
	at := dirNameAt[class]
	last := -1
	for _, e := range es {
		name := u16le(e.Name)
		rec := make([]byte, (at+len(name)+7)&^7)
		if len(buf)+at+len(name) > max {
			break
		}
		if class == 0x0c {
			binary.LittleEndian.PutUint32(rec[8:], uint32(len(name)))
		} else {
			e.times(rec[8:])
			binary.LittleEndian.PutUint64(rec[40:], uint64(e.Size))
			binary.LittleEndian.PutUint64(rec[48:], uint64(e.alloc()))
			binary.LittleEndian.PutUint32(rec[56:], e.attrs())
			binary.LittleEndian.PutUint32(rec[60:], uint32(len(name)))
		}
		switch class {
		case 0x25:
			binary.LittleEndian.PutUint64(rec[96:], e.ID)
		case 0x26:
			binary.LittleEndian.PutUint64(rec[72:], e.ID)
		}
		copy(rec[at:], name)
		if last >= 0 {
			binary.LittleEndian.PutUint32(buf[last:], uint32(len(buf)-last))
		}
		last = len(buf)
		buf = append(buf, rec...)
		n++
	}
	if last >= 0 {
		buf = buf[:last+at+len(u16le(es[n-1].Name))] // the last record carries no padding
	}
	return buf, n
}

// Volume is what QUERY_INFO reports for a share's file system.
type Volume struct {
	Label   string
	Serial  uint32
	Created time.Time
	Total   int64 // allocation units of 4 KiB
	Free    int64
}

// FileInfo encodes a QUERY_INFO file-information class for e; ok is false for a class it does not know.
func FileInfo(class byte, e DirEntry, path string) (b []byte, ok bool) {
	basic := make([]byte, 40)
	e.times(basic)
	binary.LittleEndian.PutUint32(basic[32:], e.attrs())
	std := make([]byte, 24)
	binary.LittleEndian.PutUint64(std[0:], uint64(e.alloc()))
	binary.LittleEndian.PutUint64(std[8:], uint64(e.Size))
	binary.LittleEndian.PutUint32(std[16:], 1)
	if e.Dir {
		std[21] = 1
	}
	id := binary.LittleEndian.AppendUint64(nil, e.ID)
	switch class {
	case 4: // FileBasicInformation
		return basic, true
	case 5: // FileStandardInformation
		return std, true
	case 6: // FileInternalInformation
		return id, true
	case 7: // FileEaInformation
		return make([]byte, 4), true
	case 18: // FileAllInformation
		b = append(append(append(basic, std...), id...), make([]byte, 4)...) // EA size
		b = binary.LittleEndian.AppendUint32(b, 0x0012019f)                  // access flags
		b = append(b, make([]byte, 16)...)                                   // position, mode, alignment
		name := u16le(path)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(name)))
		return append(b, name...), true
	case 22: // FileStreamInformation
		if e.Dir {
			return nil, true
		}
		name := u16le("::$DATA")
		b = make([]byte, 24)
		binary.LittleEndian.PutUint32(b[4:], uint32(len(name)))
		binary.LittleEndian.PutUint64(b[8:], uint64(e.Size))
		binary.LittleEndian.PutUint64(b[16:], uint64(e.alloc()))
		return append(b, name...), true
	case 34: // FileNetworkOpenInformation
		b = make([]byte, 56)
		e.times(b)
		binary.LittleEndian.PutUint64(b[32:], uint64(e.alloc()))
		binary.LittleEndian.PutUint64(b[40:], uint64(e.Size))
		binary.LittleEndian.PutUint32(b[48:], e.attrs())
		return b, true
	case 35: // FileAttributeTagInformation
		b = make([]byte, 8)
		binary.LittleEndian.PutUint32(b, e.attrs())
		return b, true
	}
	return nil, false
}

// FSInfo encodes a QUERY_INFO file-system information class.
func FSInfo(class byte, v Volume) (b []byte, ok bool) {
	le := binary.LittleEndian
	switch class {
	case 1: // FileFsVolumeInformation
		label := u16le(v.Label)
		b = le.AppendUint64(nil, filetime(v.Created))
		b = le.AppendUint32(b, v.Serial)
		b = le.AppendUint32(b, uint32(len(label)))
		return append(append(b, 0, 0), label...), true
	case 3: // FileFsSizeInformation
		b = le.AppendUint64(le.AppendUint64(nil, uint64(v.Total)), uint64(v.Free))
		return le.AppendUint32(le.AppendUint32(b, 8), 512), true
	case 4: // FileFsDeviceInformation: a disk, remote
		return le.AppendUint32(le.AppendUint32(nil, 7), 0x20), true
	case 5: // FileFsAttributeInformation
		name := u16le("NTFS")
		b = le.AppendUint32(nil, 0x00c706ff)
		b = le.AppendUint32(le.AppendUint32(b, 255), uint32(len(name)))
		return append(b, name...), true
	case 7: // FileFsFullSizeInformation
		b = le.AppendUint64(le.AppendUint64(le.AppendUint64(nil, uint64(v.Total)), uint64(v.Free)), uint64(v.Free))
		return le.AppendUint32(le.AppendUint32(b, 8), 512), true
	case 11: // FileFsSectorSizeInformation
		b = make([]byte, 28)
		for i := 0; i < 4; i++ {
			le.PutUint32(b[4*i:], 4096)
		}
		le.PutUint32(b[16:], 3) // aligned device, partition aligned
		return b, true
	}
	return nil, false
}

// TreeConnect answers a TREE_CONNECT; pipe is true for IPC$.
func (s *SMBServer) TreeConnect(m *SMB, sessID uint64, pipe bool, access uint32) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:], 16)
	b[2] = 1
	if pipe {
		b[2] = 2
	} else {
		binary.LittleEndian.PutUint32(b[4:], 0x800) // allow namespace caching off-line: manual
	}
	binary.LittleEndian.PutUint32(b[12:], access)
	return append(s.header(m, 0, sessID), b...)
}

// Create answers a CREATE that opened e as fid; created is true when the file is new.
func (s *SMBServer) Create(m *SMB, sessID uint64, fid [16]byte, e DirEntry, created bool) []byte {
	b := make([]byte, 89)
	binary.LittleEndian.PutUint16(b[0:], 89)
	binary.LittleEndian.PutUint32(b[4:], 1) // FILE_OPENED
	if created {
		binary.LittleEndian.PutUint32(b[4:], 2)
	}
	e.times(b[8:])
	binary.LittleEndian.PutUint64(b[40:], uint64(e.alloc()))
	binary.LittleEndian.PutUint64(b[48:], uint64(e.Size))
	binary.LittleEndian.PutUint32(b[56:], e.attrs())
	copy(b[64:], fid[:])
	return append(s.header(m, 0, sessID), b...)
}

// Close answers a CLOSE.
func (s *SMBServer) Close(m *SMB, sessID uint64) []byte {
	b := make([]byte, 60)
	binary.LittleEndian.PutUint16(b[0:], 60)
	return append(s.header(m, 0, sessID), b...)
}

// Read answers a READ with data.
func (s *SMBServer) Read(m *SMB, sessID uint64, data []byte) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:], 17)
	b[2] = 80
	binary.LittleEndian.PutUint32(b[4:], uint32(len(data)))
	return append(append(s.header(m, 0, sessID), b...), data...)
}

// Write answers a WRITE of n bytes.
func (s *SMBServer) Write(m *SMB, sessID uint64, n int) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:], 17)
	binary.LittleEndian.PutUint32(b[4:], uint32(n))
	return append(s.header(m, 0, sessID), b...)
}

// Buffer answers QUERY_DIRECTORY and QUERY_INFO, whose replies are one output buffer.
func (s *SMBServer) Buffer(m *SMB, sessID uint64, out []byte) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint16(b[0:], 9)
	binary.LittleEndian.PutUint16(b[2:], 72)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(out)))
	if len(out) == 0 {
		b = append(b, 0)
	}
	return append(append(s.header(m, 0, sessID), b...), out...)
}

// Ioctl answers an IOCTL with output.
func (s *SMBServer) Ioctl(m *SMB, sessID uint64, out []byte) []byte {
	b := make([]byte, 48)
	binary.LittleEndian.PutUint16(b[0:], 49)
	binary.LittleEndian.PutUint32(b[4:], m.CtlCode)
	copy(b[8:], m.FileID[:])
	binary.LittleEndian.PutUint32(b[24:], 112)
	binary.LittleEndian.PutUint32(b[32:], 112)
	binary.LittleEndian.PutUint32(b[36:], uint32(len(out)))
	return append(append(s.header(m, 0, sessID), b...), out...)
}

package core

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"net"
)

// SPDY/3.1 as kubectl before 1.30 and client-go tools speak it for exec: each of the exec's
// streams (error, stdin, stdout, stderr, resize) is a SPDY stream the client opens with a
// "streamtype" header; header blocks are zlib-compressed with the draft's dictionary, one
// compression context per direction for the connection's life.

// spdyDict is the SPDY/3 draft's header compression dictionary.
var spdyDict = []byte("\x00\x00\x00\aoptions\x00\x00\x00\x04head\x00\x00\x00\x04post\x00\x00\x00\x03put\x00\x00\x00\x06delete\x00\x00\x00\x05trace\x00\x00\x00\x06accept\x00\x00\x00\x0eaccept-charset\x00\x00\x00\x0faccept-encoding\x00\x00\x00\x0faccept-language\x00\x00\x00\raccept-ranges\x00\x00\x00\x03age\x00\x00\x00\x05allow\x00\x00\x00\rauthorization\x00\x00\x00\rcache-control\x00\x00\x00\nconnection\x00\x00\x00\fcontent-base\x00\x00\x00\x10content-encoding\x00\x00\x00\x10content-language\x00\x00\x00\x0econtent-length\x00\x00\x00\x10content-location\x00\x00\x00\vcontent-md5\x00\x00\x00\rcontent-range\x00\x00\x00\fcontent-type\x00\x00\x00\x04date\x00\x00\x00\x04etag\x00\x00\x00\x06expect\x00\x00\x00\aexpires\x00\x00\x00\x04from\x00\x00\x00\x04host\x00\x00\x00\bif-match\x00\x00\x00\x11if-modified-since\x00\x00\x00\rif-none-match\x00\x00\x00\bif-range\x00\x00\x00\x13if-unmodified-since\x00\x00\x00\rlast-modified\x00\x00\x00\blocation\x00\x00\x00\fmax-forwards\x00\x00\x00\x06pragma\x00\x00\x00\x12proxy-authenticate\x00\x00\x00\x13proxy-authorization\x00\x00\x00\x05range\x00\x00\x00\areferer\x00\x00\x00\vretry-after\x00\x00\x00\x06server\x00\x00\x00\x02te\x00\x00\x00\atrailer\x00\x00\x00\x11transfer-encoding\x00\x00\x00\aupgrade\x00\x00\x00\nuser-agent\x00\x00\x00\x04vary\x00\x00\x00\x03via\x00\x00\x00\awarning\x00\x00\x00\x10www-authenticate\x00\x00\x00\x06method\x00\x00\x00\x03get\x00\x00\x00\x06status\x00\x00\x00\x06200 OK\x00\x00\x00\aversion\x00\x00\x00\bHTTP/1.1\x00\x00\x00\x03url\x00\x00\x00\x06public\x00\x00\x00\nset-cookie\x00\x00\x00\nkeep-alive\x00\x00\x00\x06origin100101201202205206300302303304305306307402405406407408409410411412413414415416417502504505203 Non-Authoritative Information204 No Content301 Moved Permanently400 Bad Request401 Unauthorized403 Forbidden404 Not Found500 Internal Server Error501 Not Implemented503 Service UnavailableJan Feb Mar Apr May Jun Jul Aug Sept Oct Nov Dec 00:00:00 Mon, Tue, Wed, Thu, Fri, Sat, Sun, GMTchunked,text/html,image/png,image/jpg,image/gif,application/xml,application/xhtml+xml,text/plain,text/javascript,publicprivatemax-age=gzip,deflate,sdchcharset=utf-8charset=iso-8859-1,utf-,*,enq=0.")

// feed is the decompressor's input: the header blocks received so far. It is a ByteReader, so
// flate reads no further than the bytes a block needs.
type feed struct{ b []byte }

func (f *feed) Read(p []byte) (int, error) {
	if len(f.b) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, f.b)
	f.b = f.b[n:]
	return n, nil
}

func (f *feed) ReadByte() (byte, error) {
	if len(f.b) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	b := f.b[0]
	f.b = f.b[1:]
	return b, nil
}

type spdyExec struct {
	c       net.Conn
	r       *bufio.Reader
	in      feed
	zr      io.ReadCloser
	out     bytes.Buffer
	zw      *zlib.Writer
	ids     map[string]uint32 // streamtype -> stream id
	types   map[uint32]string
	pending [][]byte // stdin that came before every stream was open
	closed  bool     // stdin's FIN arrived
}

// spdyFrame reads one frame: control frames give their type, data frames their stream id.
func spdyFrame(r io.Reader) (control bool, typ uint16, id uint32, flags byte, payload []byte, err error) {
	var h [8]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	control, flags = h[0]&0x80 != 0, h[4]
	n := int(h[5])<<16 | int(h[6])<<8 | int(h[7])
	if n > 256<<10 {
		err = errors.New("spdy: frame too large")
		return
	}
	if control {
		typ = binary.BigEndian.Uint16(h[2:])
	} else {
		id = binary.BigEndian.Uint32(h[:]) & 0x7fffffff
	}
	payload = make([]byte, n)
	_, err = io.ReadFull(r, payload)
	return
}

// headers decompresses one header block (bounded) and returns its pairs.
func (s *spdyExec) headers(block []byte) (map[string]string, error) {
	s.in.b = append(s.in.b, block...)
	if s.zr == nil {
		zr, err := zlib.NewReaderDict(&s.in, spdyDict)
		if err != nil {
			return nil, err
		}
		s.zr = zr
	}
	u32 := func() (int, error) {
		var b [4]byte
		_, err := io.ReadFull(s.zr, b[:])
		return int(binary.BigEndian.Uint32(b[:])), err
	}
	n, err := u32()
	if err != nil || n > 64 {
		return nil, errors.New("spdy: bad header block")
	}
	h := map[string]string{}
	for range n {
		var kv [2]string
		for i := range kv {
			l, err := u32()
			if err != nil || l > 8<<10 {
				return nil, errors.New("spdy: bad header")
			}
			b := make([]byte, l)
			if _, err := io.ReadFull(s.zr, b); err != nil {
				return nil, err
			}
			kv[i] = string(b)
		}
		h[kv[0]] = kv[1]
	}
	return h, nil
}

func (s *spdyExec) control(typ uint16, flags byte, payload []byte) error {
	b := []byte{0x80, 3, byte(typ >> 8), byte(typ), flags, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}
	_, err := s.c.Write(append(b, payload...))
	return err
}

func (s *spdyExec) data(id uint32, flags byte, payload []byte) error {
	b := binary.BigEndian.AppendUint32(nil, id)
	b = append(b, flags, byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload)))
	_, err := s.c.Write(append(b, payload...))
	return err
}

// handle takes a control frame: a new stream is answered with an empty SYN_REPLY.
func (s *spdyExec) handle(typ uint16, payload []byte) error {
	switch {
	case typ == 1 && len(payload) >= 10: // SYN_STREAM
		id := binary.BigEndian.Uint32(payload) & 0x7fffffff
		h, err := s.headers(payload[10:])
		if err != nil {
			return err
		}
		if t := h["streamtype"]; t != "" && s.ids[t] == 0 {
			s.ids[t], s.types[id] = id, t
		}
		if s.zw == nil {
			s.zw, _ = zlib.NewWriterLevelDict(&s.out, zlib.DefaultCompression, spdyDict)
		}
		s.zw.Write([]byte{0, 0, 0, 0}) // no headers
		s.zw.Flush()
		reply := binary.BigEndian.AppendUint32(nil, id)
		reply = append(reply, s.out.Bytes()...)
		s.out.Reset()
		return s.control(2, 0, reply)
	case typ == 8 && len(payload) >= 4: // HEADERS: read to keep the decompressor in step
		_, err := s.headers(payload[4:])
		return err
	case typ == 6: // PING
		return s.control(6, 0, payload)
	case typ == 7: // GOAWAY
		return io.EOF
	}
	return nil
}

// spdyAccept reads frames until the client has opened every stream the exec asked for.
func spdyAccept(c net.Conn, r *bufio.Reader, want []string) (*spdyExec, error) {
	s := &spdyExec{c: c, r: r, ids: map[string]uint32{}, types: map[uint32]string{}}
	for {
		missing := false
		for _, w := range want {
			missing = missing || s.ids[w] == 0
		}
		if !missing {
			return s, nil
		}
		control, typ, id, flags, p, err := spdyFrame(r)
		if err != nil {
			return nil, err
		}
		if control {
			err = s.handle(typ, p)
		} else if s.types[id] == "stdin" {
			s.pending = append(s.pending, p)
			s.closed = s.closed || flags&1 != 0
		}
		if err != nil {
			return nil, err
		}
	}
}

func (s *spdyExec) recv() (byte, []byte, error) {
	for {
		if len(s.pending) > 0 {
			p := s.pending[0]
			s.pending = s.pending[1:]
			if len(p) > 0 {
				return 0, p, nil
			}
			continue
		}
		if s.closed {
			s.closed = false
			return 255, nil, nil
		}
		control, typ, id, flags, p, err := spdyFrame(s.r)
		if err != nil {
			return 0, nil, err
		}
		if control {
			if err := s.handle(typ, p); err != nil {
				return 0, nil, err
			}
			continue
		}
		switch s.types[id] {
		case "stdin":
			s.closed = flags&1 != 0
			if len(p) > 0 {
				return 0, p, nil
			}
		case "resize":
			return 4, p, nil
		}
	}
}

func (s *spdyExec) send(ch byte, b []byte) bool {
	if ch == 0 || ch > 3 {
		return true
	}
	id := s.ids[[]string{1: "stdout", 2: "stderr", 3: "error"}[ch]]
	for id != 0 && len(b) > 0 {
		n := min(len(b), 32<<10)
		if s.data(id, 0, b[:n]) != nil {
			return false
		}
		b = b[n:]
	}
	return true
}

func (s *spdyExec) close() {
	for _, t := range []string{"stdout", "stderr", "error"} {
		if id := s.ids[t]; id != 0 {
			s.data(id, 1, nil) // FIN
		}
	}
}

// Package link is the bounded TLS transport. A connection handles one request.
package link

import (
	"encoding/binary"
	"io"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func readFrame(r io.Reader, v any) error {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(h[:])
	if size == 0 || size > p.MaxFrame {
		return p.ErrInvalid
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	return p.DecodeCanonical(raw, v)
}
func writeFrame(w io.Writer, v any) error {
	raw, err := p.Encode(v)
	if err != nil {
		return err
	}
	if len(raw) > p.MaxFrame {
		return p.ErrCapacity
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	frame = append(frame, raw...)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

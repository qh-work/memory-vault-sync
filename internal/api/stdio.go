package api

import (
	"bufio"
	"context"
	"io"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

const MaxLine = 128 * 1024

// Serve treats an oversized line as a terminal framing error. Inputs and
// unexpected exception text never become diagnostics.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer, mcp bool) error {
	reader := bufio.NewScanner(in)
	reader.Buffer(make([]byte, 4096), MaxLine)
	if mcp {
		return s.serveMCP(ctx, reader, in, out)
	}
	for reader.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var reply any
		if s.Access != nil || s.Session != nil || s.Notes != nil {
			reply = s.HandleAgent(ctx, reader.Bytes())
		} else {
			reply = s.Handle(ctx, reader.Bytes())
		}
		raw, err := replyLine(reply)
		if err != nil {
			return err
		}
		if n, err := out.Write(raw); err != nil {
			return err
		} else if n != len(raw) {
			return io.ErrShortWrite
		}
	}
	if reader.Err() != nil {
		return p.ErrInvalid
	}
	return nil
}

func replyLine(reply any) ([]byte, error) {
	raw, err := p.Encode(reply)
	if err != nil {
		return nil, err
	}
	if len(raw) > 2*p.MaxFrame {
		return nil, p.ErrCapacity
	}
	return append(raw, '\n'), nil
}

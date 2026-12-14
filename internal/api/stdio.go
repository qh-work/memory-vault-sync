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
	session := mcpSession{server: s}
	for reader.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var reply any
		if mcp {
			reply = session.call(ctx, reader.Bytes())
			if reply == nil {
				continue
			}
		} else if s.Access != nil || s.Session != nil || s.Notes != nil {
			reply = s.HandleAgent(ctx, reader.Bytes())
		} else {
			reply = s.Handle(ctx, reader.Bytes())
		}
		raw, err := p.Encode(reply)
		if err != nil {
			return err
		}
		if len(raw) > 2*p.MaxFrame {
			return p.ErrCapacity
		}
		if _, err := out.Write(append(raw, '\n')); err != nil {
			return err
		}
	}
	if reader.Err() != nil {
		return p.ErrInvalid
	}
	return nil
}

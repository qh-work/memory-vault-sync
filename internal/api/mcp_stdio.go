package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"io"
	"slices"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// Compare string IDs by decoded value and integers without a float conversion.
// The empty key is reserved for invalid IDs, including fractional numbers.
func mcpRequestID(raw jsontext.Value) string {
	if len(raw) == 0 || len(raw) > 128 {
		return ""
	}
	switch raw.Kind() {
	case jsontext.KindString:
		var id string
		if p.Decode(raw, &id) == nil {
			return "s" + id
		}
	case jsontext.KindNumber:
		if !bytes.ContainsAny(raw, ".eE") && raw.IsValid() {
			if string(raw) == "-0" {
				return "0"
			}
			return string(raw)
		}
	}
	return ""
}

// Only a cancellation notification can bypass the serial dispatcher.
func mcpIDs(line []byte) (request, cancellation string) {
	var req rpc
	if p.Decode(line, &req) != nil || req.Protocol != "2.0" || req.Method == "" || req.Method == "initialize" {
		return "", ""
	}
	if len(req.ID) != 0 || req.Method != "notifications/cancelled" {
		return mcpRequestID(req.ID), ""
	}
	var args struct {
		ID     jsontext.Value `json:"requestId"`
		Reason jsontext.Value `json:"reason"`
		Meta   jsontext.Value `json:"_meta"`
	}
	if p.Decode(req.Params, &args) != nil ||
		len(args.Reason) != 0 && args.Reason.Kind() != jsontext.KindString ||
		len(args.Meta) != 0 && args.Meta.Kind() != jsontext.KindBeginObject {
		return "", ""
	}
	return "", mcpRequestID(args.ID)
}

// Interrupt blocking I/O only on transport shutdown. A request cancellation
// must never close a shared stream. Plain io.Reader/Writer has no interrupt.
func interruptMCP(ctx context.Context, stream any) func() {
	c, ok := stream.(io.Closer)
	if !ok {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = c.Close()
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

type mcpPending struct {
	id     string
	ctx    context.Context
	cancel context.CancelFunc
}

type mcpJob struct {
	mcpPending
	line []byte
}

func (job mcpJob) run(transport context.Context, session *mcpSession, out io.Writer) error {
	defer job.cancel()
	// Transport shutdown can wake the active job before cancellation
	// reaches every queued child context. Check the parent independently.
	stopped := func() bool { return transport.Err() != nil || job.ctx.Err() != nil }
	if stopped() {
		return nil
	}
	// A legacy client only observes a revision when the response makes it
	// onto the pipe. Cancellation can suppress even a committed save. Keep
	// that save in the database but require a fresh read before another edit.
	delivered := false
	if notes := session.server.Notes; session.ready && notes != nil {
		before := notes.view
		defer func() {
			if !delivered {
				notes.view = before
			}
		}()
	}
	reply := session.call(job.ctx, job.line)
	if reply == nil || stopped() {
		return nil
	}
	raw, err := replyLine(reply)
	if err != nil {
		return err
	}
	disarm := interruptMCP(transport, out)
	defer disarm()
	if stopped() {
		return nil
	}
	// Once Write starts the response is committed to the transport.
	n, err := out.Write(raw)
	if err == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	delivered = err == nil
	return err
}

// The reader owns the pending list. Exactly one worker owns the session,
// tools and replies. Eight waiting lines cost at most 1 MiB before backpressure.
func (s *Server) serveMCP(parent context.Context, reader *bufio.Scanner, in io.Reader, out io.Writer) error {
	ctx, stop := context.WithCancelCause(parent)
	defer stop(nil)
	jobs := make(chan mcpJob, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		session := mcpSession{server: s}
		for job := range jobs {
			if err := job.run(ctx, &session, out); err != nil {
				stop(err)
				return
			}
		}
	}()

	var pending []mcpPending
	for ctx.Err() == nil {
		disarm := interruptMCP(ctx, in)
		more := reader.Scan()
		disarm()
		if !more || ctx.Err() != nil {
			break
		}
		id, target := mcpIDs(reader.Bytes())
		pending = slices.DeleteFunc(pending, func(q mcpPending) bool { return q.ctx.Err() != nil })
		if target != "" {
			for _, q := range pending {
				if q.id == target {
					q.cancel()
				}
			}
			continue
		}
		job := mcpJob{line: bytes.Clone(reader.Bytes())}
		job.id = id
		job.ctx, job.cancel = context.WithCancel(ctx)
		if id != "" {
			pending = append(pending, job.mcpPending)
		}
		select {
		case jobs <- job:
		case <-ctx.Done():
			job.cancel()
		}
	}
	close(jobs)
	<-done
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if reader.Err() != nil {
		return p.ErrInvalid
	}
	return nil
}

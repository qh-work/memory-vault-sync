package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"unicode/utf8"

	"github.com/qh-work/memory-vault-sync/internal/api"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// A terminal or pipe may stay open indefinitely. Only the reader and a
// bounded buffer survive cancellation, never the profile lock or a write.
func readHostInput(ctx context.Context, in io.Reader, maximum int, line bool) (string, error) {
	done := make(chan []byte, 1)
	go func() {
		if line {
			scan := bufio.NewScanner(in)
			scan.Buffer(nil, maximum+2)
			if scan.Scan() {
				done <- scan.Bytes()
			} else {
				done <- nil
			}
			return
		}
		raw, err := io.ReadAll(io.LimitReader(in, int64(maximum+3)))
		if err != nil {
			done <- nil
			return
		}
		if bytes.HasSuffix(raw, []byte("\n")) {
			raw = bytes.TrimSuffix(raw[:len(raw)-1], []byte("\r"))
		}
		done <- raw
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case raw := <-done:
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if len(raw) == 0 || len(raw) > maximum || !utf8.Valid(raw) {
			return "", p.ErrInvalid
		}
		return string(raw), nil
	}
}

// For a model without tool calling, the host fixes the one allowed operation.
// Read a single bounded value, including embedded newlines. Even a complete
// JSON object is literal text, never a second tool request.
func single(ctx context.Context, local *api.Server, c settings, op string, in io.Reader, out io.Writer) error {
	if c.forEdit || c.ifRev != "" {
		return singleOutput(out, local.HandleSingleEdit(ctx, c.editInput, c.topic, c.aka, c.ifRev))
	}
	args := map[string]any{}
	var offline bool
	if op == "receive" {
		if c.via != "" {
			if err := local.PollChat(ctx); err == p.ErrOffline {
				offline = true
			} else if err != nil {
				return err
			}
		}
		args[op] = true
		args["after"] = c.after
	} else {
		maximum := 1024
		if op == "recall" {
			maximum = 256
		}
		text, err := readHostInput(ctx, in, maximum, false)
		if err != nil {
			return err
		}
		args[op] = text
		if c.request != "" {
			args["request"] = c.request
		}
		if c.intent != "" {
			args["intent"] = c.intent
		}
		if c.memory != "" {
			args["memory"] = c.memory
		}
		if c.reply != "" {
			args["reply"] = c.reply
		}
		if c.topic != "" {
			args["topic"] = c.topic
		}
		if c.aka != "" {
			args["aka"] = c.aka
		}
	}
	raw, err := p.Encode(args)
	if err != nil {
		return err
	}
	result := local.HandleAgent(ctx, raw)
	if reply, ok := result.(map[string]any); offline && ok {
		// The local, authenticated inbox remains readable through a relay
		// outage. Empty cached results must never imply an up-to-date mailbox.
		reply["offline"] = true
		reply["partial"] = true
	}
	return singleOutput(out, result)
}

func singleOutput(out io.Writer, result any) error {
	if err := output(out, result); err != nil {
		return err
	}
	if failure, ok := result.(api.Response); ok && !failure.OK {
		if failure.Error == p.Code(p.ErrConflict) {
			return p.ErrConflict
		}
		return p.ErrInvalid
	}
	return nil
}

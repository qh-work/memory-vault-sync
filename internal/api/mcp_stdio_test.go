package api

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

const mcpRead = `{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"recall","arguments":{"query":"Atlas"}}}` + "\n"

func cancelLine(id string) string {
	return `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + id + `,"reason":"stop"}}` + "\n"
}

func TestMCPStdioIDs(t *testing.T) {
	for raw, want := range map[string]string{
		`""`: "s", `"\u0031"`: "s1", "1": "1", "-0": "0",
		"9007199254740993": "9007199254740993", strings.Repeat("9", 128): strings.Repeat("9", 128),
		"1e2": "", "1.0": "", "null": "", "true": "", "01": "", strings.Repeat("9", 129): "",
	} {
		if got := mcpRequestID(jsontext.Value(raw)); got != want {
			t.Fatalf("ID %q: got %q, want %q", raw, got, want)
		}
	}
	for _, bad := range []string{
		cancelLine("null"), cancelLine("1.0"), cancelLine("1e0"),
		cancelLine(`1,"requestId":2`), cancelLine(`1,"extra":true`),
		cancelLine(`1,"_meta":[]`),
		strings.Replace(cancelLine("1"), `"stop"`, "false", 1),
		strings.Replace(cancelLine("1"), `"stop"`, "null", 1),
		strings.Replace(cancelLine("1"), `"method"`, `"id":null,"method"`, 1),
		strings.Replace(cancelLine("1"), `"method"`, `"id":2,"method"`, 1),
		strings.Replace(cancelLine("1"), `"2.0"`, `"2"`, 1),
	} {
		if _, target := mcpIDs([]byte(bad)); target != "" {
			t.Fatal("invalid notification cancelled a request")
		}
	}
}

// A lock wait lets us deliver a cancellation before the next tool starts.
// The next live call still returns a normal timeout result on its own ID.
func TestMCPStdioCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		waiting := make(chan struct{})
		calls := 0
		s := Server{Notes: &NoteHost{Acquire: func(ctx context.Context) (*v.Vault, func() error, error) {
			calls++
			if calls == 1 {
				close(waiting)
				<-ctx.Done()
				return nil, nil, ctx.Err()
			}
			return nil, nil, p.ErrBusy
		}}}
		ctx, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		in, send := io.Pipe()
		defer send.Close()
		var out bytes.Buffer
		done := make(chan error, 1)
		go func() { done <- s.Serve(ctx, in, &out, true) }()
		io.WriteString(send, fmt.Sprintf(mcpRead, "7"))
		<-waiting
		io.WriteString(send, cancelLine(`"7"`)+cancelLine("42")+fmt.Sprintf(mcpRead, `"abc"`)+
			cancelLine(`"\u0061bc"`)+fmt.Sprintf(mcpRead, "42"))
		synctest.Wait()
		if calls != 1 || out.Len() != 0 {
			t.Fatal("wrong ID cancelled a number or queued request dispatched concurrently")
		}
		io.WriteString(send, cancelLine("7"))
		send.Close()
		if err := <-done; err != nil || calls != 2 || bytes.Count(out.Bytes(), []byte("\n")) != 1 ||
			!strings.Contains(out.String(), `"id":42`) || !strings.Contains(out.String(), "busy") {
			t.Fatalf("cancelled or lost a request: %v %d %s", err, calls, out.String())
		}
	})
}

func TestMCPStdioCancellationAfterCommit(t *testing.T) {
	s := endpoint(t)
	s.Access, _ = NewAccess("recall,remember", nil)
	committed := make(chan struct{})
	calls := 0
	s.Notes = &NoteHost{Acquire: func(ctx context.Context) (*v.Vault, func() error, error) {
		calls++
		return s.Vault, func() error {
			if calls == 1 {
				close(committed)
				<-ctx.Done()
			}
			return nil
		}, nil
	}}
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	in, send := io.Pipe()
	defer send.Close()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, in, &out, true) }()
	const init = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{}}}` + "\n"
	const ready = `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
	const save = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"remember","arguments":{"text":"Atlas saved","topic":"atlas"}}}` + "\n"
	io.WriteString(send, init+cancelLine("0")+ready+save)
	select {
	case <-committed:
	case <-ctx.Done():
		t.Fatal("write did not finish")
	}
	const change = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"remember","arguments":{"text":"unseen","topic":"atlas"}}}` + "\n"
	io.WriteString(send, cancelLine("1")+change+fmt.Sprintf(mcpRead, "2"))
	send.Close()
	if err := <-done; err != nil || calls != 3 || bytes.Count(out.Bytes(), []byte("\n")) != 3 ||
		!strings.Contains(out.String(), "conflict") ||
		strings.Contains(out.String(), `"id":1`) || !strings.Contains(out.String(), "Atlas saved") {
		t.Fatalf("cancelled save should commit without advancing the client's view: %v %s", err, out.String())
	}
}

func TestUndeliveredLegacyReadDoesNotPermitAnEdit(t *testing.T) {
	for _, mode := range []string{"cancel", "release_failure", "write_failure"} {
		t.Run(mode, func(t *testing.T) {
			s := endpoint(t)
			s.Access, _ = NewAccess("recall,remember", nil)
			if err := s.Vault.SaveNote("Atlas C14", v.Labels{Topic: "atlas"}, ""); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			s.Notes = &NoteHost{Acquire: func(context.Context) (*v.Vault, func() error, error) {
				return s.Vault, func() error {
					switch mode {
					case "cancel":
						cancel()
					case "release_failure":
						return p.ErrBusy
					}
					return nil
				}, nil
			}}
			session := mcpSession{server: s, ready: true}
			const read = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"recall","arguments":{"query":"atlas"}}}`
			job := mcpJob{mcpPending: mcpPending{ctx: ctx, cancel: cancel}, line: []byte(read)}
			var out io.Writer = io.Discard
			if mode == "write_failure" {
				in, pipe := io.Pipe()
				in.Close()
				defer pipe.Close()
				out = pipe
			}
			if err := job.run(t.Context(), &session, out); (err != nil) != (mode == "write_failure") {
				t.Fatal(mode, err)
			}
			if err := s.Notes.view.Save(s.Vault, "Atlas D16", v.Labels{Topic: "atlas"}, ""); err != p.ErrConflict {
				t.Fatal("unseen revision advanced the view", err)
			}
		})
	}
}

func TestMCPStdioDrainBeforeFramingError(t *testing.T) {
	var in, want, out bytes.Buffer
	for i := range 96 {
		fmt.Fprintf(&in, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"ping\"}\n", i)
		fmt.Fprintf(&want, "{\"id\":%d,\"jsonrpc\":\"2.0\",\"result\":{}}\n", i)
	}
	in.WriteString(strings.Repeat("a", MaxLine+1))
	err := new(Server).Serve(t.Context(), &in, &out, true)
	if err != p.ErrInvalid || !bytes.Equal(out.Bytes(), want.Bytes()) {
		t.Fatal("ordered responses lost before oversized frame", err)
	}
}

// Model the interval after transport shutdown and before cancellation has
// propagated to a particular job. Do not rely on goroutine scheduling.
func TestMCPStdioTransportStopsQueuedJob(t *testing.T) {
	for _, phase := range []string{"queued", "in_flight"} {
		t.Run(phase, func(t *testing.T) {
			transport, stop := context.WithCancel(t.Context())
			defer stop()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls, want := 0, 1
			if phase == "queued" {
				stop()
				want = 0
			}
			s := Server{Notes: &NoteHost{Acquire: func(context.Context) (*v.Vault, func() error, error) {
				calls++
				stop()
				return nil, nil, p.ErrBusy
			}}}
			job := mcpJob{
				mcpPending: mcpPending{ctx: ctx, cancel: cancel},
				line:       []byte(fmt.Sprintf(mcpRead, "1")),
			}
			var out bytes.Buffer
			err := job.run(transport, &mcpSession{server: &s}, &out)
			if err != nil || calls != want || out.Len() != 0 || ctx.Err() == nil {
				t.Fatalf("shutdown: %v, %d calls, %d output bytes", err, calls, out.Len())
			}
		})
	}
}

func TestMCPStdioDeadlineWithFullQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		calls := 0
		s := Server{Notes: &NoteHost{Acquire: func(wait context.Context) (*v.Vault, func() error, error) {
			calls++
			<-wait.Done()
			return nil, nil, wait.Err()
		}}}
		var in, out bytes.Buffer
		for i := range 32 {
			fmt.Fprintf(&in, mcpRead, fmt.Sprint(i))
		}
		err := s.Serve(ctx, &in, &out, true)
		if err != context.DeadlineExceeded || out.Len() != 0 || calls != 1 {
			t.Fatalf("deadline: %v, %d calls, %d output bytes", err, calls, out.Len())
		}
	})
}

func TestMCPStdioShutdown(t *testing.T) {
	for _, writeError := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			in, send := io.Pipe()
			defer send.Close()
			read, out := io.Pipe()
			defer read.Close()
			done := make(chan error, 1)
			go func() { done <- new(Server).Serve(ctx, in, out, true) }()
			io.WriteString(send, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
			synctest.Wait() // blocked on both streams
			want := context.Canceled
			if writeError {
				read.Close()
				want = io.ErrClosedPipe
			} else {
				stop()
			}
			if err := <-done; !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
		})
	}
}

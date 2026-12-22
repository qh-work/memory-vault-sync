// Command vault runs one local-first memory and mail endpoint.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/api"
	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

const help = `Memory Vault — encrypted peer memory and agent mail

vault demo                         Run a disposable loopback exchange
vault demo --answer                Check a signed stock limit over loopback
vault version                      Print the release version
vault capabilities [SECTION]       Describe the installed binary without opening a profile
vault verify-answer [--reason-code]  Check a signed answer. Optional JSON errors on stderr
vault handoff --profile NAME --chat NAME [--offer]   Check or offer one approved item over a direct pairing
vault init    --profile NAME
vault remember --profile NAME [--topic NAME] [--aka WORDS] [--if-rev new|REV]
vault recall   --profile NAME [--brief | --for-edit]         Read one query from stdin
vault send     --profile NAME --chat NAME [--request KEY] [--intent notice|request] [--memory session|review] [--reply REF]
vault receive  --profile NAME --chat NAME [--after CURSOR]   Preview one page
vault invite   --profile NAME --as NAME [--expect ID | --renew] [--scope SCOPE] [--listen IP:PORT | --via ID] [--out NEW_FILE]
vault pair     --profile NAME --as NAME [same options except --renew and --out]       Read invitation from stdin
vault unpair   --profile NAME --as NAME                      Revoke this contact
vault agent   --session             Temporary notes. No profile, network or disk
vault agent   --profile NAME [--notes | --chat NAME | --inbox NAME]
vault agent   --profile NAME --allow LIST [--to NAME=ID]
vault mcp     --profile NAME [same access options as agent]
vault init    --state DIR --key-file FILE
vault run     --state DIR --key-file FILE [--admin] [--send] [network options]
vault serve   --state DIR --key-file FILE --listen IP:PORT [network options]
vault backup  --state DIR --key-file FILE --out NEW_FILE
vault restore --state NEW_DIR --key-file FILE --from BACKUP

Use --profile NAME or separate --state DIR --key-file FILE paths.
Agent and MCP provide only recall unless the host explicitly adds tools.
--notes creates a missing profile and grants local recall and remember.
--brief shows one unambiguous local hit or a review/missing status.
--for-edit takes the exact local topic name on stdin. It grants no write access.
--if-rev requires --topic. Use new only for creation. Do not combine with --request.
Pass note text on stdin. Keep revisions in the host, out of prompts.
--chat selects one paired contact and enables two-way mail with automatic retries.
--inbox selects one contact for receiving only. Mail never executes instructions.
On paired JSON Lines agents, receive can wait 1 to 60000 ms with wait_ms.
Ask capabilities for mail, session, work, security, offline_named_notes or mcp_stdio.
An agent with both mail and persistent notes also requires --bridge-notes.
Pair over a private channel. Pipe the invitation line or use --out in a private directory.
The line is too long to paste into many terminals. Never put it into a prompt.
Agent reads short JSON lines such as {"recall":"topic"}. MCP uses JSON-RPC.
Run has a larger host API. Grant full permissions or import records only in run --admin.
Network use is opt-in. Compact agents cannot start sync or change their tools.

Handoff reads JSON from stdin. Ask with {"item":"HF-17"} or add "min_revision".
Offer one approved snapshot with --offer, e.g. {"item":"HF-17","revision":3,"state":"cancelled"}.
Start the offer first. A signed status never grants permission to act.

Network options
  --network                  Enable outbound connections on explicit sync
  --listen IP:PORT           Also accept peer calls. Port 0 picks a free port
  --scope loopback|lan|internet   Choose one address scope (default loopback)
  --advertise IP:PORT        Override the signed contact endpoint
  --directory N              Serve up to N voluntarily published contact cards
  --router                   Explicitly offer public routing via --directory
  --sync-every DURATION      Opt into repeated sync (minimum 5s)
  --route-every DURATION     Refresh volunteer neighbours and join (1m to 1d)
  --announce-every DURATION  Publish this public card periodically (5m to 14d)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, help)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		code := p.Code(err)
		switch {
		case errors.Is(err, errUndated):
			code = "undated"
		case errors.Is(err, os.ErrExist):
			code = "already_exists"
		case errors.Is(err, os.ErrNotExist):
			code = "file_missing"
		case errors.Is(err, os.ErrPermission):
			code = "permission_denied"
		}
		if reasonCode(os.Args[1:]) {
			// Keep stdout empty on every refusal. Never echo the claim.
			_ = output(os.Stderr, map[string]string{"reason": code})
		} else {
			fmt.Fprintln(os.Stderr, "vault:", code)
		}
		os.Exit(1)
	}
}

func output(w io.Writer, value any) error {
	raw, err := p.Encode(value)
	if err != nil {
		return err
	}
	_, err = w.Write(append(raw, '\n'))
	return err
}

type settings struct {
	handoff                                   *handoffInput
	create, notes, brief, renew, forEdit      bool
	session, bridge, inbox, localNotes        bool
	intent, memory, reply                     string
	as, chat, expect, via                     string
	topic, aka, request, ifRev                string
	editInput                                 string
	after                                     uint64
	access                                    *api.Access
	state, key, out, scope, listen, advertise string
	online, admin, send, router               bool
	interval, routeEvery, announceEvery       time.Duration
	directory                                 int64
}

func parse(command string, args []string) (settings, error) {
	var c settings
	var profile, allow string
	var inbox string
	var recipients []string
	fs := flag.NewFlagSet("vault", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	// Reject ambiguous choices instead of silently accepting a later alias,
	// profile or network scope. Only the allowlist of --to values repeats.
	choice := func(dst *string, name, def string) {
		*dst = def
		seen := false
		fs.Func(name, "", func(value string) error {
			if seen || value == "" {
				return p.ErrInvalid
			}
			seen = true
			*dst = value
			return nil
		})
	}
	choice(&profile, "profile", "")
	choice(&c.state, "state", "")
	choice(&c.key, "key-file", "")
	if command == "recall" || command == "agent" || command == "mcp" {
		fs.BoolVar(&c.brief, "brief", false, "")
	}
	switch command {
	case "init":
	case "handoff":
		c.handoff = &handoffInput{}
		choice(&c.chat, "chat", "")
		fs.BoolFunc("offer", "", func(value string) error {
			if value != "true" || c.handoff.offer != nil {
				return p.ErrInvalid
			}
			c.handoff.offer = &v.Handoff{}
			return nil
		})
	case "recall":
		fs.BoolFunc("for-edit", "", func(value string) error {
			if c.forEdit || value != "true" {
				return p.ErrInvalid
			}
			c.forEdit = true
			return nil
		})
	case "remember":
		choice(&c.ifRev, "if-rev", "")
		choice(&c.topic, "topic", "")
		choice(&c.aka, "aka", "")
		choice(&c.request, "request", "")
	case "send", "receive":
		choice(&c.chat, "chat", "")
		if command == "send" {
			choice(&c.request, "request", "")
			choice(&c.intent, "intent", "")
			choice(&c.memory, "memory", "")
			choice(&c.reply, "reply", "")
		} else {
			fs.Uint64Var(&c.after, "after", 0, "")
		}
	case "invite", "pair", "unpair":
		choice(&c.as, "as", "")
		if command == "invite" {
			choice(&c.out, "out", "")
			fs.BoolVar(&c.renew, "renew", false, "")
		}
		if command != "unpair" {
			choice(&c.expect, "expect", "")
			choice(&c.listen, "listen", "")
			choice(&c.scope, "scope", string(link.Loopback))
			choice(&c.via, "via", "")
		}
	case "restore":
		choice(&c.out, "from", "")
	case "backup":
		choice(&c.out, "out", "")
	case "serve", "run", "mcp", "agent":
		fs.BoolVar(&c.online, "network", false, "")
		choice(&c.listen, "listen", "")
		choice(&c.advertise, "advertise", "")
		choice(&c.scope, "scope", string(link.Loopback))
		fs.BoolVar(&c.router, "router", false, "")
		fs.Int64Var(&c.directory, "directory", 0, "")
		fs.DurationVar(&c.interval, "sync-every", 0, "")
		fs.DurationVar(&c.routeEvery, "route-every", 0, "")
		fs.DurationVar(&c.announceEvery, "announce-every", 0, "")
		if command == "run" {
			fs.BoolVar(&c.admin, "admin", false, "")
		}
		if command == "run" {
			fs.BoolVar(&c.send, "send", false, "")
		}
		if command == "agent" || command == "mcp" {
			choice(&allow, "allow", "")
			fs.BoolVar(&c.notes, "notes", false, "")
			fs.BoolVar(&c.session, "session", false, "")
			fs.BoolVar(&c.bridge, "bridge-notes", false, "")
			choice(&inbox, "inbox", "")
			choice(&c.chat, "chat", "")
			fs.Func("to", "", func(arg string) error { recipients = append(recipients, arg); return nil })
		}
	default:
		return c, p.ErrInvalid
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return c, p.ErrInvalid
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["session"] {
		// Select a completely separate, memory-only transport before resolving
		// a home directory, opening a database or granting any network access.
		if !c.session || len(args) != 1 {
			return c, p.ErrInvalid
		}
		var err error
		c.access, err = api.NewAccess("recall,remember", nil)
		return c, err
	}
	if inbox != "" {
		if !v.ValidName(inbox) || set["chat"] || set["notes"] || set["bridge-notes"] {
			return c, p.ErrInvalid
		}
		c.inbox, c.chat = true, inbox
	}
	if c.reply != "" && c.intent == "" {
		c.intent = "notice"
	}
	if c.reply != "" && (c.intent != "notice" || len(c.reply) != 22) ||
		c.intent != "" && c.intent != "notice" && c.intent != "request" ||
		c.memory != "" && (c.intent == "" || c.memory != "session" && c.memory != "review") {
		return c, p.ErrInvalid
	}
	if set["chat"] && !v.ValidName(c.chat) || (command == "send" || command == "receive" || command == "handoff") && !set["chat"] {
		return c, p.ErrInvalid
	}
	switch command {
	case "invite", "pair", "unpair":
		if !v.ValidName(c.as) || c.renew && set["expect"] || set["expect"] && !p.ValidID(c.expect) || set["via"] && !p.ValidID(c.via) ||
			set["via"] && set["listen"] {
			return c, p.ErrInvalid
		}
		if command != "unpair" {
			c.create = profile != "" && c.via == "" && !c.renew
			if c.via == "" && c.listen == "" {
				if c.scope != string(link.Loopback) {
					return c, p.ErrInvalid
				}
				c.listen = "127.0.0.1:0"
			}
		}
	case "remember", "recall":
		if c.forEdit && (profile == "" || set["brief"]) {
			return c, p.ErrInvalid
		}
		if c.ifRev != "" && (profile == "" || c.topic == "" || c.request != "" ||
			c.ifRev != "new" && !v.ValidTopicRevision(c.ifRev)) {
			return c, p.ErrInvalid
		}
		// Do not let a missing value swallow a switch such as --aka --if-rev=...
		// Use --topic=-name for dash-prefixed labels. Revisions can start with '-'.
		guarded := c.forEdit || c.ifRev != ""
		for _, arg := range args {
			if !strings.HasPrefix(arg, "-") || arg == c.ifRev {
				continue
			}
			name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if guarded || name == "if-rev" || name == "for-edit" {
				if !set[name] {
					return c, p.ErrInvalid
				}
				delete(set, name)
			}
		}
		// An edit with a real revision must never initialize a missing profile.
		c.create = command == "remember" && profile != "" && (c.ifRev == "" || c.ifRev == "new")
		grants := "recall"
		if command == "remember" {
			grants += ",remember"
		}
		c.access, _ = api.NewAccess(grants, nil)
	case "agent", "mcp":
		if !set["allow"] {
			allow = "recall"
		}
		if c.notes || c.chat != "" {
			// Shortcut permissions are complete, never modifiers of raw flags.
			for name := range set {
				switch name {
				case "profile", "state", "key-file", "notes", "chat", "inbox", "brief", "bridge-notes":
				default:
					return c, p.ErrInvalid
				}
			}
			if c.notes {
				if profile == "" && c.chat == "" {
					return c, p.ErrInvalid
				}
				allow = "recall,remember"
				c.create = c.chat == ""
			}
		}
		if c.chat == "" {
			var err error
			c.access, err = api.NewAccess(allow, recipients)
			if err != nil {
				return c, err
			}
			if c.access.MixesNotesAndMail() != c.bridge {
				return c, p.ErrInvalid
			}
		} else if c.notes != c.bridge {
			return c, p.ErrInvalid
		}
	}
	if profile != "" {
		if c.state != "" || c.key != "" || !regexp.MustCompile("^[a-z][a-z0-9_-]{0,31}$").MatchString(profile) {
			return c, p.ErrInvalid
		}
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return c, p.ErrInvalid
		}
		c.state = filepath.Join(home, ".memory-vault", "v2", "data", "v-"+profile)
		c.key = filepath.Join(home, ".memory-vault", "v2", "keys", "v-"+profile+".key")
	}
	if c.key == "" || c.state == "" ||
		command == "serve" && c.listen == "" || (command == "backup" || command == "restore") && c.out == "" ||
		c.router && c.directory == 0 || c.directory != 0 && c.listen == "" || c.directory < 0 || c.directory > 1000000 {
		return c, p.ErrInvalid
	}
	c.online = c.online || c.listen != ""
	c.localNotes = (command == "agent" || command == "mcp") && profile != "" &&
		!c.online && c.chat == "" && c.access.NotesOnly()
	if c.interval != 0 && (!c.online || c.interval < 5*time.Second) ||
		c.routeEvery != 0 && (!c.router || c.routeEvery < time.Minute || c.routeEvery > 24*time.Hour) ||
		c.announceEvery != 0 && (!c.online || c.announceEvery < 5*time.Minute || c.announceEvery > 14*24*time.Hour) {
		return c, p.ErrInvalid
	}
	scope := link.Scope(c.scope)
	if c.scope != "" && scope != link.Loopback && scope != link.LAN && scope != link.Internet {
		return c, p.ErrInvalid
	}
	if c.advertise != "" && (!p.ValidEndpoint(c.advertise) || !scope.Allows(netip.MustParseAddrPort(c.advertise).Addr())) {
		return c, p.ErrInvalid
	}
	if c.listen != "" {
		bound, err := netip.ParseAddrPort(c.listen)
		if err != nil || scope == link.Loopback && !scope.Allows(bound.Addr()) || c.advertise == "" && !scope.Allows(bound.Addr()) {
			return c, p.ErrInvalid
		}
	}
	state, err := filepath.Abs(c.state)
	if err != nil {
		return c, p.ErrInvalid
	}
	key, err := filepath.Abs(c.key)
	if err != nil {
		return c, p.ErrInvalid
	}
	rel, err := filepath.Rel(state, key)
	if err == nil && (rel == "." || filepath.IsLocal(rel)) {
		return c, p.ErrInvalid
	}
	return c, nil
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return p.ErrInvalid
	}
	switch args[0] {
	case "help", "--help", "-h", "version", "--version", "verify-answer":
		if len(args) != 1 && !reasonCode(args) {
			return p.ErrInvalid
		}
	}
	switch args[0] {
	case "help", "--help", "-h":
		_, err := fmt.Fprint(out, help)
		return err
	case "version", "--version":
		_, err := fmt.Fprintln(out, p.Version)
		return err
	case "capabilities":
		if len(args) == 1 {
			return output(out, api.Capabilities())
		}
		if len(args) != 2 {
			return p.ErrInvalid
		}
		section, err := api.CapabilitySection(args[1])
		if err != nil {
			return err
		}
		return output(out, section)
	case "verify-answer":
		return verifyAnswer(in, out, time.Now)
	case "demo":
		if len(args) != 1 && (len(args) != 2 || args[1] != "--answer") {
			return p.ErrInvalid
		}
		return demo(ctx, out, len(args) == 2)
	}
	command := args[0]
	c, err := parse(command, args[1:])
	if err != nil {
		return err
	}
	if c.session {
		local := api.Server{Access: c.access, Session: api.NewSession()}
		defer local.Session.Clear()
		return stdioHost(ctx, &local, in, out, command, nil)
	}
	if c.handoff != nil {
		if err := c.handoff.read(ctx, in); err != nil {
			return err
		}
	}
	path := filepath.Join(c.state, "vault.db")
	if c.localNotes {
		return serveNotes(ctx, c, path, args[0], in, out)
	}
	// A slow producer must not hold a profile lock. Check the revision
	// only after input is ready, inside the actual write transaction.
	if c.forEdit || c.ifRev != "" {
		maximum := 1024
		if c.forEdit {
			maximum = 64
		}
		c.editInput, err = readHostInput(ctx, in, maximum, false)
		if err != nil {
			return err
		}
		if c.ifRev != "" {
			if err := v.ValidateNote(c.editInput, v.Labels{Topic: c.topic, Aka: c.aka}); err != nil {
				return err
			}
		}
	}
	create := command == "init"
	if c.create {
		_, stateErr := os.Lstat(path)
		_, keyErr := os.Lstat(c.key)
		if errors.Is(stateErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
			create = true
		}
		// Partially present profiles must be repaired by their operator.
		if !create && (stateErr != nil || keyErr != nil) {
			return os.ErrNotExist
		}
	}
	if create {
		if err := createKey(path, c.key); err != nil {
			return err
		}
	}
	key, err := s.Key(c.key)
	if err != nil {
		return err
	}
	if command == "restore" {
		defer clear(key)
		id, err := s.Restore(path, c.out, key)
		if err != nil {
			return err
		}
		return output(out, map[string]string{"id": id, "version": p.Version})
	}
	if command == "backup" {
		defer clear(key)
		if err := s.BackupProfile(path, c.out, key); err != nil {
			return err
		}
		return output(out, map[string]bool{"encrypted": true, "receive_keys": false})
	}
	db, err := s.Open(path, key, create)
	clear(key)
	if err != nil {
		return err
	}
	defer db.Close()
	if command == "init" {
		return output(out, map[string]string{"id": db.Identity().ID, "version": p.Version})
	}
	if c.as != "" {
		return pairCommand(ctx, db, c, command, in, out)
	}
	if c.chat != "" {
		offline, err := v.New(db, v.Options{})
		if err != nil {
			return err
		}
		chat, err := offline.Chat(c.chat)
		if err != nil {
			return err
		}
		if c.handoff != nil {
			return runHandoff(ctx, db, chat, c.chat, *c.handoff, out)
		}
		if c.inbox || command == "receive" {
			c.access, err = api.NewInboxAccess(c.chat, chat.ID)
		} else {
			c.access, err = api.NewChatAccess(c.chat, chat.ID, c.notes)
		}
		if err != nil {
			return err
		}
		c.online, c.scope, c.listen, c.via = true, string(chat.Scope), chat.Bind, chat.Via
		c.interval = 5 * time.Second
	}
	return serve(ctx, db, c, command, in, out)
}

func createKey(path, key string) error {
	for _, file := range []string{path, path + ".keys"} {
		if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
			return os.ErrExist
		}
	}
	return s.GenerateKey(key)
}

func serve(parent context.Context, db *s.DB, c settings, mode string, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	options := v.Options{DirectoryLimit: c.directory, OpenRouting: c.router}
	var network *link.Transport
	var err error
	if c.online {
		network, err = link.New(db.Identity(), link.Scope(c.scope))
		if err != nil {
			return err
		}
		options.Transport = network
	}
	vault, err := v.New(db, options)
	if err != nil {
		return err
	}
	local := api.Server{Vault: vault, Access: c.access, Admin: c.admin, Send: c.send, Online: c.online, Brief: c.brief}
	if mode == "remember" || mode == "recall" || mode == "send" || mode == "receive" {
		return single(ctx, &local, c, mode, in, out)
	}
	addr := c.advertise
	networkErr := make(chan error, 1)
	if c.listen != "" {
		listener, err := net.Listen("tcp", c.listen)
		if err != nil {
			return err
		}
		defer listener.Close()
		if addr == "" {
			addr = listener.Addr().String()
		}
		handler := vault.Handle
		if c.chat != "" {
			handler = local.ChatHandler
		}
		wg.Go(func() { networkErr <- network.Serve(ctx, listener, handler) })
	}
	if addr != "" {
		a, err := netip.ParseAddrPort(addr)
		if err != nil || !p.ValidEndpoint(addr) || !link.Scope(c.scope).Allows(a.Addr()) {
			return p.ErrInvalid
		}
		local.Endpoints = []string{addr}
	}
	if c.router {
		if _, err := vault.Card(local.Endpoints); err != nil {
			return err
		}
	}
	// These independent timers are local operator choices. No request over
	// the peer protocol or MCP can start, enable or change them.
	every := func(name string, interval time.Duration, task func() error) {
		if interval == 0 {
			return
		}
		wg.Go(func() {
			tick := time.NewTicker(interval)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					if err := task(); err != nil && ctx.Err() == nil && !errors.Is(err, p.ErrBusy) {
						fmt.Fprintln(os.Stderr, name, p.Code(err))
					}
				}
			}
		})
	}
	if c.listen != "" && (c.interval == 0 || c.interval > time.Minute) {
		every("expiry", time.Minute, func() error { _, err := vault.Sweep(256); return err })
	} else {
		// A long-running notes-only host may have previously issued cards.
		// This local cleanup is independent of network activity and timers.
		every("keys", time.Minute, func() error { return db.Identity().RetireKeys(time.Now().Unix()) })
	}
	if c.chat != "" {
		// Flush this contact's overdue work once at startup, with a short
		// deadline. Idle relay checks back off on subsequent ticks.
		_ = local.SyncChat(ctx, false)
		every("chat", c.interval, func() error { return local.SyncChat(ctx, true) })
	} else {
		every("sync", c.interval, func() error { _, err := vault.Tick(ctx, 16); return err })
	}
	every("routes", c.routeEvery, func() error {
		if _, err := vault.Card(local.Endpoints); err != nil {
			return err
		}
		if _, err := vault.Refresh(ctx); err != nil {
			return err
		}
		_, err := vault.Join(ctx)
		return err
	})
	every("announce", c.announceEvery, func() error {
		if _, err := vault.Card(local.Endpoints); err != nil {
			return err
		}
		report, err := vault.Announce(ctx, 5, 3)
		if err == nil && report.Published < 5 {
			return p.ErrCapacity
		}
		return err
	})
	if mode == "serve" {
		card, err := vault.Card(local.Endpoints)
		if err != nil {
			return err
		}
		if err := output(out, card); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-networkErr:
			return err
		}
	}
	return stdioHost(ctx, &local, in, out, mode, networkErr)
}

// An idle stdin may stay open across cancellation. Both profile and
// session hosts must return promptly so their caller can release state.
func stdioHost(ctx context.Context, local *api.Server, in io.Reader, out io.Writer, mode string, networkErr <-chan error) error {
	stdio := make(chan error, 1)
	go func() { stdio <- local.Serve(ctx, in, out, mode == "mcp") }()
	select {
	case <-ctx.Done():
		return nil
	case err := <-networkErr:
		return err
	case err := <-stdio:
		return err
	}
}

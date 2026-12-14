package vault

import (
	"bytes"
	"path/filepath"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func TestRestoredReceiverCanRepeatOnlyDurableReceipts(t *testing.T) {
	for _, useRelay := range []bool{false, true} {
		name := "direct"
		if useRelay {
			name = "relay"
		}
		t.Run(name, func(t *testing.T) {
			f := world()
			a, b, r := f.node(t), f.node(t), f.node(t)
			pair(t, a, b, r)
			relay := ""
			if useRelay {
				relay = r.ID()
			}
			seal := func(to p.Card) p.Packet {
				t.Helper()
				packet, err := a.self.Seal(to, p.Content{Text: "synthetic response"}, 3600, f.clock())
				check(t, err)
				return packet
			}
			saved := seal(b.card)
			neverSaved := seal(b.card)
			if useRelay {
				_, err := r.put(a.ID(), saved)
				check(t, err)
			}
			original, fresh, err := b.save(saved, relay)
			check(t, err)
			if !fresh {
				t.Fatal("missing initial delivery")
			}
			// Lose the confirmation before the sender (and relay) see it.
			snapshot := filepath.Join(t.TempDir(), "backup", "notes.vault")
			check(t, b.db.Backup(snapshot))
			f.now.Add(1)
			later, err := b.PairCard(b.card.Endpoints)
			check(t, err)
			check(t, b.db.Close())
			f.now.Add(1)
			b.path = filepath.Join(t.TempDir(), "restored", "vault.db")
			_, err = s.Restore(b.path, snapshot, b.key)
			check(t, err)
			b.open(t, false)
			got, fresh, err := b.save(saved, relay)
			check(t, err)
			if fresh || !bytes.Equal(original.Signature, got.Signature) || b.status(t).Inbox != 1 {
				t.Fatal("retry did not return exactly the saved receipt")
			}
			if useRelay {
				check(t, r.confirm(b.ID(), got))
				result, err := r.check(a.ID(), b.ID(), saved.ID())
				check(t, err)
				if result.Receipt == nil || !bytes.Equal(original.Signature, result.Receipt.Signature) {
					t.Fatal("relay did not return the original receipt")
				}
			}
			// Identity and saved receipt alone cannot read another old packet.
			_, _, err = b.save(neverSaved, relay)
			want(t, err, p.ErrAuth)
			mutated := saved
			mutated.Signature = bytes.Clone(saved.Signature)
			mutated.Signature[len(mutated.Signature)-1] ^= 1
			if mutated.ID() != saved.ID() {
				t.Fatal("id must commit to content independently of signatures")
			}
			_, _, err = b.save(mutated, relay)
			want(t, err, p.ErrAuth)
			reissued, err := b.Card(b.card.Endpoints)
			check(t, err)
			if reissued.Replaces(later) != nil || bytes.Equal(reissued.Box, later.Box) {
				t.Fatal("restore did not advance the more recent pin with fresh keys")
			}
			_, fresh, err = b.save(seal(reissued), relay)
			check(t, err)
			if !fresh || b.status(t).Inbox != 2 {
				t.Fatal("no delivery with replacement keys")
			}
			check(t, b.Revoke(a.ID()))
			_, _, err = b.save(saved, relay)
			want(t, err, p.ErrAuth)
		})
	}
}

func TestRestoredClockKeepsNotesButDoesNotRecreateRetiredKeys(t *testing.T) {
	f := world()
	b := f.node(t)
	original := f.now.Load()
	id := b.note(t, "local synthetic evidence")
	f.now.Add(45 * 86400)
	_, err := b.Sweep(1)
	check(t, err)
	f.now.Store(original)
	b.restart(t)
	note, err := b.Inspect(id)
	check(t, err)
	if note.Record.Text != "local synthetic evidence" {
		t.Fatal("clock correction lost notes")
	}
	_, err = b.Card(b.card.Endpoints)
	want(t, err, p.ErrExpired)
	_, err = b.PairCard(b.card.Endpoints)
	want(t, err, p.ErrExpired)
}

// A newer, already pinned card may postdate the backup by less than a
// second. Restore has no way to infer that an intervening publication exists.
func TestRestoredCardConflictRequiresFreshRevision(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	archive := filepath.Join(t.TempDir(), "save", "vault.bak")
	check(t, b.db.Backup(archive))
	pinned, err := b.PairCard(b.card.Endpoints)
	check(t, err)
	trust := func(c p.Card) error {
		return a.Trust(b.ID(), Peer{Card: c, Allow: Permissions{Send: true}}, false)
	}
	check(t, trust(pinned))
	check(t, b.db.Close())
	b.path = filepath.Join(t.TempDir(), "restore", "vault.db")
	_, err = s.Restore(b.path, archive, b.key)
	check(t, err)
	b.open(t, false)
	stale, err := b.Card(b.card.Endpoints)
	check(t, err)
	if stale.Revision != pinned.Revision || bytes.Equal(stale.Box, pinned.Box) {
		t.Fatal("expected distinct keys at the same revision")
	}
	want(t, trust(stale), p.ErrConflict)
	f.now.Add(1)
	next, err := b.PairCard(b.card.Endpoints)
	check(t, err)
	check(t, trust(next))
	want(t, trust(pinned), p.ErrConflict)
}

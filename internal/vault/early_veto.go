package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// The two fixed-width IDs are authenticated independently. Only a veto by
// the same proposer applies, even if a third party learns the packet ID.
// Retain it for the full delivery window of an already signed proposal.
type earlyVeto struct {
	Peer    string
	Expires int64
}

func holdVeto(tx *s.Tx, peer, id string, now int64) error {
	pair := peer + id
	key := tx.Blind("earlyVeto", pair)
	if _, ok, err := s.Get[earlyVeto](tx, "earlyVeto", key); err != nil || ok {
		return err
	}
	if err := tx.Adjust("earlyVeto", 1, 4096); err != nil {
		return err
	}
	if err := tx.Adjust("earlyVeto"+contactKey(tx, peer), 1, 64); err != nil {
		return err
	}
	m := earlyVeto{Peer: peer, Expires: now + p.MaxTTL + p.MaxClockSkew}
	if err := schedule(tx, expiry{"earlyVeto", pair, m.Expires}); err != nil {
		return err
	}
	return s.Put(tx, "earlyVeto", key, m)
}

func expireVeto(tx *s.Tx, e expiry) error {
	key := tx.Blind("earlyVeto", e.ID)
	m, err := s.MustGet[earlyVeto](tx, "earlyVeto", key)
	if err != nil {
		return err
	}
	if m.Expires != e.At {
		return p.ErrCorrupt
	}
	if err := tx.Adjust("earlyVeto", -1, 0); err != nil {
		return err
	}
	if err := tx.Adjust("earlyVeto"+contactKey(tx, m.Peer), -1, 0); err != nil {
		return err
	}
	return tx.Delete("earlyVeto", key)
}

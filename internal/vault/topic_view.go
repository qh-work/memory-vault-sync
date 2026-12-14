package vault

import (
	"encoding/base64"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// A revision only compares the current local topic head. It cannot select a
// record or grant access. Key it to this profile and invalidate it on restore.
func topicRevision(tx *s.Tx, gen, id string) string {
	if id == "" {
		return ""
	}
	key := tx.Blind("topic-revision", gen, id)
	return base64.RawURLEncoding.EncodeToString([]byte(key[:16]))
}

// Revision is for a full, current local hit. Callers must also withhold it
// when shortening or hiding that hit.
func (e Evidence) Revision() string {
	if !e.Local || e.Older || e.Topic == "" || e.State != "current" {
		return ""
	}
	return e.revision
}

// TopicView belongs to one sequential notes client. It holds no note bodies.
// Eviction means a client must read the current entry again before editing.
type TopicView struct {
	recent [32]struct{ topic, rev string }
	next   int
}

func (v *TopicView) current(topic string) string {
	name := topicName(topic)
	for _, entry := range v.recent {
		if entry.topic == name {
			return entry.rev
		}
	}
	return ""
}

func (v *TopicView) track(topic, rev string) {
	name := topicName(topic)
	for i := range v.recent {
		if v.recent[i].topic == name {
			v.recent[i].rev = rev
			return
		}
	}
	v.recent[v.next].topic, v.recent[v.next].rev = name, rev
	v.next = (v.next + 1) % len(v.recent)
}

// Observe records a full entry actually returned by the compact interface.
// A hidden or abbreviated result must not be passed here.
func (v *TopicView) Observe(e Evidence) {
	if rev := e.Revision(); rev != "" {
		v.track(e.Topic, rev)
	}
}

// Save allows creation or a change to the exact local version this client
// has read or written. A successful request-key replay needs no new write.
func (v *TopicView) Save(db *Vault, text string, labels Labels, request string) error {
	return db.saveNote(text, labels, request, v)
}

// ValidTopicRevision verifies syntax only. SaveRevision checks the head atomically.
func ValidTopicRevision(value string) bool {
	if len(value) != 22 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 16
}

// ReadTopic looks up one local topic with the writer's normalization. An
// empty result means the name is unused. Aliases and partial keyword matches
// must never select an edit target, even when there is only one search hit.
func (db *Vault) ReadTopic(name string) (Evidence, string, error) {
	if name == "" || validLabel(name, 64) != nil {
		return Evidence{}, "", p.ErrInvalid
	}
	var hit Evidence
	var alias string
	err := db.db.View(func(tx *s.Tx) error {
		key := topicKey(tx, name)
		head, ok, err := s.Get[topicHead](tx, "topics", key)
		if err != nil || !ok {
			return err
		}
		g, err := relation(tx, head.ID)
		if err != nil {
			return err
		}
		if g.Forgotten || g.Root != head.Root || topicKey(tx, g.Topic) != key {
			return p.ErrCorrupt
		}
		if g.ReplacedBy != "" {
			return p.ErrConflict
		}
		hit, err = db.evidence(tx, head.ID)
		if err != nil {
			return err
		}
		if !hit.Local {
			return p.ErrAuth
		}
		alias = g.Aka
		return nil
	})
	if err != nil {
		return Evidence{}, "", err
	}
	return hit, alias, nil
}

// SaveRevision uses only the precondition supplied in this call. An omitted
// revision permits creation. A stale or unrelated revision cannot upsert.
func (db *Vault) SaveRevision(text string, labels Labels, expected string) (string, error) {
	var view TopicView
	if expected != "" {
		if labels.Topic == "" || !ValidTopicRevision(expected) {
			return "", p.ErrInvalid
		}
		view.track(labels.Topic, expected)
	}
	if err := view.Save(db, text, labels, ""); err != nil {
		return "", err
	}
	return view.current(labels.Topic), nil
}

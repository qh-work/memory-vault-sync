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

// SaveRevision uses only the precondition supplied in this call. An omitted
// revision permits creation. A stale or unrelated revision cannot upsert.
func (db *Vault) SaveRevision(text string, labels Labels, expected string) (string, error) {
	var view TopicView
	if expected != "" {
		if labels.Topic == "" || len(expected) != 22 {
			return "", p.ErrInvalid
		}
		if raw, err := base64.RawURLEncoding.Strict().DecodeString(expected); err != nil || len(raw) != 16 {
			return "", p.ErrInvalid
		}
		view.track(labels.Topic, expected)
	}
	if err := view.Save(db, text, labels, ""); err != nil {
		return "", err
	}
	return view.current(labels.Topic), nil
}

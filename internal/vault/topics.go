package vault

import (
	"strings"
	"unicode"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// Labels are local search aids. Unlike a signed record's tags they never
// leave the profile, even when the operator selects the record for sharing.
type Labels struct {
	Topic string `json:"topic,omitempty"`
	Aka   string `json:"aka,omitempty"`
}

type topicHead struct {
	Root string
	ID   string
}

func topicName(topic string) string {
	return normalize(strings.Join(strings.Fields(topic), " "))
}

func topicKey(tx *s.Tx, topic string) string {
	return tx.Blind("topic", topicName(topic))
}

func validLabel(text string, size int) error {
	if text == "" {
		return nil
	}
	if err := p.Text(text, size); err != nil {
		return err
	}
	if folded := normalize(text); folded != text {
		if err := p.Text(folded, size); err != nil {
			return err
		}
	}
	unsafe := func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }
	if len(tokens(text, false)) == 0 || strings.IndexFunc(text, unsafe) >= 0 || strings.ContainsAny(text, "\\\"") {
		return p.ErrInvalid
	}
	return nil
}

// SaveNote is the compact interface. A topic can only advance an existing
// compact topic. The model cannot supply IDs, edit evidence or choose an author.
func (v *Vault) SaveNote(text string, labels Labels, request string) error {
	return v.saveNote(text, labels, request, nil)
}

// ValidateNote also lets a one-shot host reject bad input before creating
// a profile. The storage path always validates independently.
func ValidateNote(text string, labels Labels) error {
	if err := p.Text(text, 1024); err != nil {
		return err
	}
	if err := validLabel(labels.Topic, 64); err != nil {
		return err
	}
	return validLabel(labels.Aka, 128)
}

func (v *Vault) saveNote(text string, labels Labels, request string, view *TopicView) error {
	if err := ValidateNote(text, labels); err != nil {
		return err
	}
	if labels == (Labels{}) {
		if request == "" {
			request = p.Digest([]byte("agent-note/1\x00" + text))
		}
		_, err := v.Remember(Note{Text: text, Kind: "note", Request: request})
		return err
	}
	args := struct {
		Text string
		Labels
	}{text, labels}
	if request == "" && labels.Topic == "" {
		raw, err := p.Encode(args)
		if err != nil {
			return err
		}
		request = p.Digest(append([]byte("agent-alias/1\x00"), raw...))
	}
	var revision string
	err := v.db.Update(func(tx *s.Tx) error {
		key := topicKey(tx, labels.Topic)
		var gen string
		if view != nil && labels.Topic != "" {
			var err error
			gen, err = generation(tx)
			if err != nil {
				return err
			}
		}
		put := func() (string, error) {
			var links Links
			var head topicHead
			if labels.Topic != "" {
				var ok bool
				var err error
				head, ok, err = s.Get[topicHead](tx, "topics", key)
				if err != nil {
					return "", err
				}
				// Compare the exact record, including across A -> B -> A.
				// Do this under the same write lock as the replacement.
				if view != nil && view.current(labels.Topic) != topicRevision(tx, gen, head.ID) {
					return "", p.ErrConflict
				}
				if ok {
					g, err := relation(tx, head.ID)
					if err != nil {
						return "", err
					}
					if g.Forgotten || g.Root != head.Root || topicKey(tx, g.Topic) != key {
						return "", p.ErrCorrupt
					}
					// A higher-authority correction or unresolved conflict needs
					// an operator decision. Never splice into that graph.
					conflict, err := hasConflict(tx, g)
					if err != nil {
						return "", err
					}
					if g.ReplacedBy != "" || conflict {
						return "", p.ErrConflict
					}
					old, err := record(tx, head.ID)
					if err != nil {
						return "", err
					}
					if old.Author != v.ID() {
						return "", p.ErrAuth
					}
					if old.Text == text && g.Aka == labels.Aka {
						return head.ID, nil
					}
					links.Supersedes = []string{head.ID}
				}
			}
			r, err := v.self.Record("note", text, nil, v.now())
			if err != nil {
				return "", err
			}
			if labels.Topic != "" && head.Root == "" {
				head.Root = r.ID
			}
			if err := admitLabeled(tx, r, links, labels, head.Root); err != nil {
				return "", err
			}
			if labels.Topic != "" {
				head.ID = r.ID
				if err := s.Put(tx, "topics", key, head); err != nil {
					return "", err
				}
			}
			return r.ID, nil
		}
		var id string
		var err error
		if request == "" {
			id, err = put()
		} else {
			id, err = once(tx, "compact", request, args, put)
		}
		if err != nil {
			return err
		}
		if request != "" {
			g, err := relation(tx, id)
			if err != nil {
				return err
			}
			if g.Forgotten {
				return p.ErrMissing
			}
			if g.ReplacedBy != "" {
				return p.ErrConflict
			}
		}
		if view != nil && labels.Topic != "" {
			revision = topicRevision(tx, gen, id)
		}
		return nil
	})
	if err == nil && revision != "" {
		view.track(labels.Topic, revision)
	}
	return err
}

// Skip arbitrarily long topic histories in one indexed read. A forgotten
// head ends a series. Reusing the name cannot revive its old chain.
func current(tx *s.Tx, id string) (string, graph, bool, error) {
	for range 16 {
		g, err := relation(tx, id)
		if err != nil {
			return "", graph{}, false, err
		}
		if g.ReplacedBy == "" {
			if g.Forgotten {
				return "", graph{}, false, nil
			}
			return id, g, false, nil
		}
		if g.Topic != "" {
			head, ok, err := s.Get[topicHead](tx, "topics", topicKey(tx, g.Topic))
			if err != nil {
				return "", graph{}, false, err
			}
			if ok && head.Root == g.Root && head.ID != id {
				id = head.ID
				continue
			}
		}
		id = g.ReplacedBy
	}
	return "", graph{}, true, nil
}

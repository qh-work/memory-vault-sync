package vault

import (
	"slices"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// Links are local annotations. Sharing a correction cannot reveal the IDs or
// text of other private records. Received data can never create local edges.
type Links struct {
	Related    []string `json:"related,omitempty"`
	Supersedes []string `json:"supersedes,omitempty"`
	Conflicts  []string `json:"conflicts,omitempty"`
}

type Note struct {
	Request string   `json:"request"`
	Kind    string   `json:"kind"`
	Text    string   `json:"text"`
	Tags    []string `json:"tags,omitempty"`
	Links
}
type graph struct {
	Links
	Labels
	Root       string `json:"root,omitempty"`
	Seq        uint64
	Forgotten  bool
	ReplacedBy string `json:"replaced_by,omitempty"`
}
type Evidence struct {
	Older  bool     `json:"older,omitzero"`
	Topic  string   `json:"topic,omitempty"`
	Review bool     `json:"review,omitzero"`
	Record p.Record `json:"record"`
	Links
	State      string `json:"state"`
	ReplacedBy string `json:"replaced_by,omitempty"`
	Local      bool   `json:"local"`
	// CurrentMatch indicates that Recall matched this record independently of its history.
	CurrentMatch bool `json:"-"`
	revision     string
}
type posting struct {
	ID     string
	Weight int
}

func memoryKey(tx *s.Tx, id string) string { return tx.Blind("memory", id) }
func record(tx *s.Tx, id string) (p.Record, error) {
	if !p.ValidID(id) {
		return p.Record{}, p.ErrInvalid
	}
	return s.MustGet[p.Record](tx, "records", memoryKey(tx, id))
}
func relation(tx *s.Tx, id string) (graph, error) {
	if !p.ValidID(id) {
		return graph{}, p.ErrInvalid
	}
	return s.MustGet[graph](tx, "graph", memoryKey(tx, id))
}
func (v *Vault) Remember(n Note) (string, error) {
	if err := p.CheckClaim(n.Kind, n.Text, n.Tags); err != nil {
		return "", err
	}
	var id string
	err := v.db.Update(func(tx *s.Tx) error {
		var err error
		id, err = once(tx, "remember", n.Request, n, func() (string, error) {
			r, err := v.self.Record(n.Kind, n.Text, n.Tags, v.now())
			if err != nil {
				return "", err
			}
			return r.ID, admit(tx, r, n.Links)
		})
		if err == nil {
			_, err = record(tx, id)
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func admit(tx *s.Tx, r p.Record, l Links) error {
	return admitLabeled(tx, r, l, Labels{}, "")
}

func admitLabeled(tx *s.Tx, r p.Record, l Links, labels Labels, root string) error {
	key := memoryKey(tx, r.ID)
	existing, ok, err := s.Get[p.Record](tx, "records", key)
	if err != nil {
		return err
	}
	if ok {
		// ML-DSA is randomized. A re-signed, identical verified claim is
		// still one record and must not replace its existing graph edges.
		if existing.ID != r.ID || existing.Author != r.Author || existing.Nonce != r.Nonce ||
			existing.Created != r.Created || existing.Kind != r.Kind || existing.Text != r.Text ||
			!slices.Equal(existing.Tags, r.Tags) {
			return p.ErrConflict
		}
		return nil
	}
	tombstone, exists, err := s.Get[graph](tx, "graph", key)
	if err != nil {
		return err
	}
	if exists {
		if tombstone.Forgotten {
			return p.ErrMissing
		}
		return p.ErrCorrupt
	}
	if len(l.Related)+len(l.Supersedes)+len(l.Conflicts) > 8 {
		return p.ErrCapacity
	}
	seen := map[string]bool{}
	for _, ids := range [][]string{l.Related, l.Supersedes, l.Conflicts} {
		for _, id := range ids {
			if seen[id] {
				return p.ErrConflict
			}
			seen[id] = true
			prior, err := relation(tx, id)
			if err != nil {
				return err
			}
			if prior.Forgotten {
				return p.ErrMissing
			}
			if slices.Contains(l.Related, id) {
				continue
			}
			if prior.ReplacedBy != "" {
				return p.ErrConflict
			}
			if slices.Contains(l.Supersedes, id) {
				prior.ReplacedBy = r.ID
			} else {
				if len(prior.Conflicts) >= 16 {
					return p.ErrCapacity
				}
				prior.Conflicts = append(prior.Conflicts, r.ID)
			}
			if err := s.Put(tx, "graph", memoryKey(tx, id), prior); err != nil {
				return err
			}
		}
	}
	if err := s.Put(tx, "records", key, r); err != nil {
		return err
	}
	seq, err := tx.Next("records")
	if err != nil {
		return err
	}
	g := graph{Links: l, Seq: seq, Labels: labels, Root: root}
	if err := s.Put(tx, "graph", key, g); err != nil {
		return err
	}
	terms := recordTerms(r, labels)
	if reviewable(tx, r, g) {
		if hint := changeKey(tx, r, seq); hint != "" {
			if err := s.Put(tx, "postings", hint, posting{r.ID, 1}); err != nil {
				return err
			}
		}
	}
	if len(terms) > 1024 {
		return p.ErrCapacity
	}
	if len(terms) == 0 {
		return p.ErrInvalid
	}
	for word, weight := range terms {
		prefix := tx.Blind("term", word)
		if err := s.Put(tx, "postings", prefix+s.Number(^seq), posting{r.ID, weight}); err != nil {
			return err
		}
		if err := tx.Adjust("df"+prefix, 1, p.MaxRevision); err != nil {
			return err
		}
	}
	return tx.Adjust("memory", 1, p.MaxRevision)
}

func (v *Vault) evidence(tx *s.Tx, id string) (Evidence, error) {
	r, err := record(tx, id)
	if err != nil {
		return Evidence{}, err
	}
	g, err := relation(tx, id)
	if err != nil {
		return Evidence{}, err
	}
	e := Evidence{Topic: g.Topic, Record: r, Local: r.Author == v.ID(), Links: g.Links, ReplacedBy: g.ReplacedBy, State: "current"}
	if g.ReplacedBy != "" {
		e.State = "superseded"
		return e, nil
	}
	conflict, err := hasConflict(tx, g)
	if err != nil {
		return Evidence{}, err
	}
	if conflict {
		e.State = "conflicted"
	} else if e.Local && e.Topic != "" {
		gen, err := generation(tx)
		if err != nil {
			return Evidence{}, err
		}
		e.revision = topicRevision(tx, gen, id)
	}
	return e, nil
}

func hasConflict(tx *s.Tx, g graph) (bool, error) {
	for _, other := range g.Conflicts {
		peer, err := relation(tx, other)
		if err != nil {
			return false, err
		}
		if !peer.Forgotten && peer.ReplacedBy == "" {
			return true, nil
		}
	}
	return false, nil
}

func (v *Vault) Inspect(id string) (Evidence, error) {
	var e Evidence
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		e, err = v.evidence(tx, id)
		return err
	})
	return e, err
}

package vault

import (
	"cmp"
	"math/bits"
	"slices"
	"strings"
	"unicode"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

func normalize(text string) string { return cases.Fold().String(norm.NFKC.String(text)) }

// Overlapping bigrams avoid needing a language model or a cloud tokenizer.
// Index single characters as well so one-character CJK queries remain useful.
func tokens(text string, index bool) map[string]int {
	out := make(map[string]int)
	add := func(word string) {
		if word != "" {
			out[word] = min(4, out[word]+1)
		}
	}
	var word strings.Builder
	var last rune
	count := 0
	flush := func() {
		add(word.String())
		word.Reset()
		if !index && count == 1 {
			add(string(last))
		}
		count = 0
		last = 0
	}
	for _, r := range normalize(text) {
		switch {
		case unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul):
			if word.Len() > 0 {
				flush()
			}
			if last != 0 {
				add(string([]rune{last, r}))
			}
			if index {
				add(string(r))
			}
			last = r
			count++
		case unicode.IsNumber(r) || unicode.IsLetter(r) || unicode.IsMark(r) && word.Len() > 0:
			if last != 0 {
				flush()
			}
			word.WriteRune(r)
		default:
			flush()
		}
	}
	flush()
	return out
}

type Search struct {
	Hits            []Evidence `json:"hits"`
	Partial         bool       `json:"partial"`
	Postings        int        `json:"postings_read"`
	NetworkAccessed bool       `json:"network_accessed"`
}
type rank struct {
	Older      bool
	ID         string
	Score      int
	Seq        uint64
	Direct     int
	Conflict   bool
	Kind       string
	ExactTopic bool
	NamedTopic bool
	HeadMatch  bool
	Text       string
	Review     bool
}

func searchableLabels(g graph, rec p.Record) string {
	if g.Labels == (Labels{}) && len(rec.Tags) == 0 {
		return ""
	}
	return normalize(g.Topic + "\n" + g.Aka + "\n" + strings.Join(rec.Tags, "\n"))
}

func order(a, b rank) int {
	if a.ExactTopic != b.ExactTopic {
		if a.ExactTopic {
			return -1
		}
		return 1
	}
	if a.Score != b.Score {
		return cmp.Compare(b.Score, a.Score)
	}
	if a.Seq != b.Seq {
		return cmp.Compare(b.Seq, a.Seq)
	}
	return cmp.Compare(a.ID, b.ID)
}

// Recall consults only the blind inverted index and bounded local graph paths.
// A hot term never triggers a scan of the entire corpus.
func (v *Vault) Recall(query string, limit int) (Search, error) {
	if err := p.Text(query, 1024); err != nil {
		return Search{}, err
	}
	exact := tokens(query, false)
	if limit < 1 || limit > 16 || len(exact) == 0 || len(exact) > 32 {
		return Search{}, p.ErrInvalid
	}
	phrase := normalize(strings.TrimSpace(query))
	queryName := topicName(query)
	question := strings.HasSuffix(phrase, "?")
	if question {
		focusTerms(exact)
	}
	exp := expand(phrase, exact)
	terms := make(map[string]bool, len(exact)+len(exp.terms))
	for word := range exact {
		terms[word] = true
	}
	for word := range exp.terms {
		terms[word] = false
	}
	var result Search
	err := v.db.View(func(tx *s.Tx) error {
		total, err := tx.Count("memory")
		if err != nil {
			return err
		}
		scores := make(map[string]rank)
		for term, direct := range terms {
			prefix := tx.Blind("term", term)
			df, err := tx.Count("df" + prefix)
			if err != nil {
				return err
			}
			if df < 0 || df > total {
				return p.ErrCorrupt
			}
			weight := 1 + bits.Len64(uint64((total+1)/(df+1)))
			keys := tx.Keys("postings", prefix, "", 97)
			if len(keys) > 96 {
				result.Partial = true
				keys = keys[:96]
			}
			for _, key := range keys {
				if len(key) != 40 {
					return p.ErrCorrupt
				}
				post, err := s.MustGet[posting](tx, "postings", key)
				if err != nil {
					return err
				}
				val := scores[post.ID]
				val.ID = post.ID
				val.Seq = ^s.Seq(key)
				strength := weight * (8 + min(12, post.Weight))
				if direct {
					val.Direct++
				} else {
					strength = strength / 2
				}
				val.Score += strength
				scores[post.ID] = val
				result.Postings++
			}
		}
		// An exact topic lookup is independent of hot-word truncation.
		head, ok, err := s.Get[topicHead](tx, "topics", tx.Blind("topic", queryName))
		if err != nil {
			return err
		}
		if ok {
			r := scores[head.ID]
			r.ID, r.Direct, r.ExactTopic = head.ID, len(exact), true
			scores[head.ID] = r
		}
		ranks := make([]rank, 0, len(scores))
		for _, r := range scores {
			ranks = append(ranks, r)
		}
		slices.SortFunc(ranks, order)
		if len(ranks) > 48 {
			ranks = ranks[:48]
			result.Partial = true
		}
		best := make([]rank, 0, len(ranks))
		index := make(map[string]int)
		for _, r := range ranks {
			// A match on a historical record resolves to its current
			// evidence. Only the best match contributes to each identity.
			id, g, short, err := current(tx, r.ID)
			if err != nil {
				return err
			}
			result.Partial = result.Partial || short
			if id == "" {
				continue
			}
			rec, err := record(tx, id)
			if err != nil {
				return err
			}
			body := normalize(rec.Text)
			labels := searchableLabels(g, rec)
			if strings.Contains(body, phrase) || strings.Contains(labels, phrase) {
				r.Score += 32 * len(exact)
			}
			if g.Topic != "" && hasPhrase(queryName, topicName(g.Topic)) {
				// A complete subject beats scattered words such as
				// “room” or “gate” shared by unrelated bookings.
				if n := len(tokens(g.Topic, false)); n >= 2 {
					r.NamedTopic = true
					r.Score += 48 * n
				}
			}
			if len(exp.groups) != 0 {
				matches := exp.matches(body + "\n" + labels)
				if r.Direct == 0 && matches == 0 {
					// A bigram from an alternate phrase is insufficient.
					// Check the full term in the matching historical note.
					if id == r.ID {
						continue
					}
					old, err := record(tx, r.ID)
					if err != nil {
						return err
					}
					history, err := relation(tx, r.ID)
					if err != nil {
						return err
					}
					if exp.matches(normalize(old.Text)+"\n"+searchableLabels(history, old)) == 0 {
						continue
					}
				}
				r.Score += matches * 36
			}
			r.HeadMatch = r.ID == id
			r.ID, r.Seq, r.Conflict = id, g.Seq, len(g.Conflicts) > 0
			if reviewable(tx, rec, g) {
				r.Kind, r.Text = rec.Kind, body
			}
			if pos, ok := index[id]; ok {
				// A higher-scoring old match must not hide a valid current one.
				matched := best[pos].HeadMatch || r.HeadMatch
				if order(r, best[pos]) < 0 {
					best[pos] = r
				}
				best[pos].HeadMatch = matched
			} else {
				index[id] = len(best)
				best = append(best, r)
			}
		}
		slices.SortFunc(best, order)
		// A multi-word question may share a single generic noun with
		// many unrelated notes. Keep close alternatives and explicit
		// conflicts. The separate change lookup still runs below.
		if len(best) > 1 && (best[0].NamedTopic || question && best[0].Direct >= 3) {
			first := best[0]
			best = slices.DeleteFunc(best, func(r rank) bool {
				weak := first.NamedTopic && !r.NamedTopic || r.Direct < first.Direct
				return !r.Conflict && weak && r.Score*2 < first.Score
			})
		}
		best, err = reviewChanges(tx, best, limit, &result)
		if err != nil {
			return err
		}
		if len(best) > limit {
			best = best[:limit]
			result.Partial = true
		}
		for _, r := range best {
			e, err := v.evidence(tx, r.ID)
			if err != nil {
				return err
			}
			e.CurrentMatch = r.HeadMatch
			e.Review = r.Review
			e.Older = r.Older
			result.Hits = append(result.Hits, e)
		}
		return nil
	})
	return result, err
}

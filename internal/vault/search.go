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
	ID    string
	Score int
	Seq   uint64
}

func order(a, b rank) int {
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
	terms := tokens(query, false)
	if limit < 1 || limit > 16 || len(terms) == 0 || len(terms) > 32 {
		return Search{}, p.ErrInvalid
	}
	var result Search
	err := v.db.View(func(tx *s.Tx) error {
		total, err := tx.Count("memory")
		if err != nil {
			return err
		}
		scores := make(map[string]rank)
		for term := range terms {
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
				val.Score += weight * (8 + min(12, post.Weight))
				scores[post.ID] = val
				result.Postings++
			}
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
		seen := make(map[string]bool)
		best := make([]rank, 0, len(ranks))
		phrase := normalize(strings.TrimSpace(query))
		for _, r := range ranks {
			// Retain matches against an old wording, but return its current correction.
			for depth := 0; depth < 16; depth++ {
				g, err := relation(tx, r.ID)
				if err != nil {
					return err
				}
				if g.ReplacedBy == "" {
					if g.Forgotten {
						r.ID = ""
					}
					break
				}
				r.ID = g.ReplacedBy
				if depth == 15 {
					result.Partial = true
					r.ID = ""
				}
			}
			if r.ID == "" || seen[r.ID] {
				continue
			}
			seen[r.ID] = true
			rec, err := record(tx, r.ID)
			if err != nil {
				return err
			}
			if strings.Contains(normalize(rec.Text), phrase) {
				r.Score += 32 * len(terms)
			}
			best = append(best, r)
		}
		slices.SortFunc(best, order)
		if len(best) > limit {
			best = best[:limit]
			result.Partial = true
		}
		for _, r := range best {
			e, err := v.evidence(tx, r.ID)
			if err != nil {
				return err
			}
			result.Hits = append(result.Hits, e)
		}
		return nil
	})
	return result, err
}

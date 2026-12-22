package vault

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// A change hint is a reason to check both notes. Only a topic or explicit
// operator links can supersede evidence. Never infer across authors or kinds.
const caution = `取消|作废|终止|中止|撤回|叫停|撤销|暂停|暂缓|搁置|延期|推迟|顺延|延后|推后|延至|改期|改到|改成|改为|移至|挪到|改用|停办|不再举行|` +
	`\b(cancelled|canceled|postponed|delayed|rescheduled|revoked|withdrawn|suspended|paused|terminated|scrapped|called[ -]+off|put on hold|moved to|changed to|no longer)\b`

var (
	reviewMarker = regexp.MustCompile(caution)
	replacement  = regexp.MustCompile(`\breplaced (by|with)\b`)
	datePrefix   = regexp.MustCompile(`^(?:[0-9]{1,2} [a-z]{3,9}|[0-9]{4}-[0-9]{2}-[0-9]{2})[:,]\s*`)
	numberedItem = regexp.MustCompile(`^(?:the )?([a-z]+ ([a-z]*[0-9][a-z0-9]*))(?:\s|[.,;!?](?:\s|$)|$)`)
	changeMarker = regexp.MustCompile(caution + `|恢复举行|照常举行|如期举行|照常进行|按原计划进行|\b(reinstated|resumed|still on|back on)\b`)
	continuation = regexp.MustCompile(`^[,，]\s*(已|已经|现已|正式|明确|确认|is|was|now|has been)?\s*$`)
	retracted    = regexp.MustCompile(`假消息|辟谣|不属实|\b(false|incorrect|untrue|not true)\b($|[.!,;:?]| (report|claim|statement|notice)\b)`)
	denied       = regexp.MustCompile(`尚未|没有|并未|从未|\b(not|never|cannot|false|incorrect|untrue|[a-z]+n['’]t)\b`)
	negated      = regexp.MustCompile(`(未|没|不|暂不|不要|不再|不会|别|无需|无须|请|勿|拟|申请|准备|打算|计划|要不要)(被|再|正式|予以)?\s*$`)
	uncertain    = regexp.MustCompile(`[?？]|是否|能否|可否|会否|如果|假如|假设|倘若|可能|或许|据说|传闻|吗|么|嘛|了没|建议|考虑|待确认|` +
		`\b(if|or not|might|maybe|could|would|unless|whether|rumor|possibly|perhaps|unlikely|may (be|get|have)|no longer (cancell?ed|postponed|delayed))\b`)
	timing = regexp.MustCompile(`(每|本|上|下|这)?(周|星期|礼拜)[一二三四五六日天]|[今明昨后]天|下周|本周|今晚|明晚|上午|下午|中午|晚上|早上|` +
		`[一二三四五六七八九十两0-9]+(年|月|日|号|点|时|分)|原计划|原定于?|预计|定于|将于|已经|现已|正式|明确|确认|` +
		`\b(at )?[0-9]{1,2}(:[0-9]{2}( ?[ap]m)?| ?[ap]m)\b|\b(the|a|an|for|is|was|be|been|will|has|have|scheduled|planned|` +
		`on|now|previously|this|next|today|tomorrow|monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b`)
)

// NeedsReview flags affirmative change language even when only the new
// version is shown. It is an advisory cue, never proof of current state.
func NeedsReview(text string) bool {
	text = normalize(text)
	return affirmative(text, reviewMarker.FindStringIndex(text)) || affirmative(text, replacement.FindStringIndex(text))
}

func firstClause(text string) string {
	if i := strings.IndexAny(text, "，。；！,;!\n"); i >= 0 {
		text = text[:i]
	}
	if i := strings.Index(text, ". "); i >= 0 {
		text = text[:i]
	}
	return text
}

func affirmative(text string, m []int) bool {
	if m == nil || retracted.MatchString(text) {
		return false
	}
	// A later negation can refer to the consequences (“cancelled and
	// will not proceed”). Questions and conditions can qualify either
	// side of the change (“cancelled if it rains”, “取消没有”).
	before, after := text[:m[0]], firstClause(text[m[1]:])
	// A named plan can itself be cancelled (发布计划取消). A plan
	// to cancel something (计划取消发布) is still tentative.
	if strings.HasSuffix(before, "计划") && strings.Trim(after, " 了.") == "" && subject(before) != "" {
		before = strings.TrimSuffix(before, "计划")
	}
	if negated.MatchString(before) || denied.MatchString(before) || strings.HasPrefix(strings.TrimSpace(after), "没有") {
		return false
	}
	return !uncertain.MatchString(text[:m[1]+len(after)])
}

// Both texts must name the same subject. Avoid prefix matching: a launch
// date changing says nothing about the launch venue or the receipt for it.
func subject(text string) string {
	text = firstClause(text)
	if part := changeMarker.FindStringIndex(text); part != nil {
		if part[0] == 0 {
			text = text[part[1]:]
		} else {
			text = text[:part[0]]
		}
	}
	text = timing.ReplaceAllString(text, " ")
	words := strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	if strings.IndexFunc(text, func(r rune) bool { return unicode.Is(unicode.Han, r) }) < 0 {
		name := strings.Join(words, " ")
		for _, suffix := range []string{" starts", " begins", " takes place"} {
			name = strings.TrimSuffix(name, suffix)
		}
		if !strings.Contains(name, " ") {
			return ""
		}
		return name
	}
	name := strings.Join(words, "")
	for _, suffix := range []string{"召开", "举行", "开始", "举办", "进行"} {
		name = strings.TrimSuffix(name, suffix)
	}
	name = strings.TrimRight(name, "已将在于的从")
	for _, suffix := range []string{"时间", "日期", "计划"} {
		name = strings.TrimSuffix(name, suffix)
	}
	if utf8.RuneCountInString(name) < 4 {
		return ""
	}
	return name
}

func reviewable(tx *s.Tx, rec p.Record, g graph) bool {
	return rec.Author == tx.LocalID() && len(rec.Text) <= 1024 && rec.Kind != "correction" &&
		g.Topic == "" && g.ReplacedBy == "" && len(g.Related)+len(g.Supersedes)+len(g.Conflicts) == 0
}

// Use an independent blind namespace in the existing encrypted index. Only
// records containing a change marker need an extra posting. Searching the
// old wording then finds the latest change even after many unrelated writes.
func changeKey(tx *s.Tx, rec p.Record, seq uint64) string {
	if rec.Author != tx.LocalID() || len(rec.Text) > 1024 {
		return ""
	}
	text := normalize(rec.Text)
	part := changeMarker.FindStringIndex(text)
	if !affirmative(text, part) {
		return ""
	}
	// “Winter Fair, now cancelled” retains the same subject. A new
	// subject after the comma may instead describe a separate event.
	clause := firstClause(text)
	if part[0] > len(clause) && !continuation.MatchString(text[len(clause):part[0]]) {
		return ""
	}
	name := subject(clause)
	if name == "" {
		return ""
	}
	return tx.Blind("change", rec.Kind, name) + s.Number(^seq)
}

// At most one look-up for each visible candidate. Do not skip past a newer
// conflicting or explicitly superseded marker to promote an older one.
func newerChange(tx *s.Tx, r rank) (rank, error) {
	if r.Kind == "" {
		return rank{}, nil
	}
	clause := firstClause(r.Text)
	if uncertain.MatchString(clause) || denied.MatchString(clause) && !affirmative(clause, changeMarker.FindStringIndex(clause)) {
		return rank{}, nil
	}
	name := subject(r.Text)
	if name == "" {
		return rank{}, nil
	}
	keys := tx.Keys("postings", tx.Blind("change", r.Kind, name), "", 1)
	if len(keys) == 0 {
		return rank{}, nil
	}
	key := keys[0]
	if len(key) != 40 {
		return rank{}, p.ErrCorrupt
	}
	seq := ^s.Seq(key)
	if seq <= r.Seq {
		return rank{}, nil
	}
	post, err := s.MustGet[posting](tx, "postings", key)
	if err != nil {
		return rank{}, err
	}
	return changeCandidate(tx, post, seq, r.Kind)
}

func changeCandidate(tx *s.Tx, post posting, seq uint64, kind string) (rank, error) {
	g, err := relation(tx, post.ID)
	if err != nil {
		return rank{}, err
	}
	if g.Forgotten || g.Seq != seq {
		return rank{}, p.ErrCorrupt
	}
	rec, err := record(tx, post.ID)
	if err != nil {
		return rank{}, err
	}
	if !reviewable(tx, rec, g) || rec.Kind != kind {
		return rank{}, nil
	}
	return rank{ID: post.ID, Seq: seq, Text: normalize(rec.Text), Review: true}, nil
}

// A replacement can share only an item identifier with a strong hit, even
// when the query never mentions that identifier. Join existing term postings
// by sequence so profiles written before this check need no reindexing.
func itemReplacement(tx *s.Tx, r rank, result *Search) (rank, error) {
	item := numberedItem.FindStringSubmatch(datePrefix.ReplaceAllString(r.Text, ""))
	if item == nil || replacement.MatchString(r.Text) {
		return rank{}, nil
	}
	const bound = 48
	first, other := tx.Blind("term", "replaced"), tx.Blind("term", item[2])
	keys := tx.Keys("postings", first, "", bound+1)
	if len(keys) > bound {
		first, other = other, first
		keys = tx.Keys("postings", first, "", bound+1)
	}
	for i, key := range keys {
		if i == bound {
			result.Partial = true
			break
		}
		if len(key) != 40 {
			return rank{}, p.ErrCorrupt
		}
		post, ok, err := s.Get[posting](tx, "postings", other+s.Number(s.Seq(key)))
		if err != nil {
			return rank{}, err
		}
		if !ok {
			continue
		}
		ch, err := changeCandidate(tx, post, ^s.Seq(key), r.Kind)
		if err != nil {
			return rank{}, err
		}
		// Match the subject before the verb, never its replacement or a
		// longer identifier. A date in the text confers no authority.
		m := replacement.FindStringIndex(ch.Text)
		if !affirmative(ch.Text, m) {
			continue
		}
		before := datePrefix.ReplaceAllString(ch.Text[:m[0]], "")
		if firstClause(before) == before && subject(before) == item[1] {
			return ch, nil
		}
	}
	return rank{}, nil
}

func reviewChanges(tx *s.Tx, ranked []rank, limit int, result *Search) ([]rank, error) {
	var out []rank
	placed := make(map[string]int)
	for _, r := range ranked {
		if _, ok := placed[r.ID]; ok {
			continue
		}
		if len(out) < limit {
			ch, err := newerChange(tx, r)
			if err != nil {
				return nil, err
			}
			if ch.ID == "" && r.Kind != "" {
				ch, err = itemReplacement(tx, r, result)
				if err != nil {
					return nil, err
				}
			}
			if ch.ID != "" {
				r.Review, r.Older = true, ch.Seq > r.Seq
				if i, ok := placed[ch.ID]; ok {
					out[i].Review = true
				} else {
					if ch.Seq < r.Seq {
						ch, r = r, ch
					}
					placed[ch.ID] = len(out)
					out = append(out, ch)
				}
			}
		}
		placed[r.ID] = len(out)
		out = append(out, r)
	}
	return out, nil
}

package vault

import (
	"fmt"
	"strings"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestBilingualParaphrasesWithDistractors(t *testing.T) {
	f := world()
	a := f.node(t)
	cases := []struct{ note, question string }{
		{"团队例会改到每周四下午三点。", "下次组会什么时候开？"},
		{"差旅报销必须保留纸质发票。", "出差费用需要什么凭证？"},
		{"产品首页背景用深蓝色。", "网站首页选的是什么颜色？"},
		{"给客户的周报只发 PDF 文件。", "周报发什么格式？"},
		{"测试环境部署到新加坡。", "预发布服务器在哪个地区？"},
		{"订单导出统一使用 UTF-8 编码。", "导出订单用什么编码？"},
		{"会议纪要由林工整理。", "谁负责记录开会内容？"},
		{"客服回复时间是工作日九点到六点。", "客服几点上班？"},
		{"访客偏好素食。", "Does the visitor prefer meatless food?"},
		{"五月机票退款正在核对。", "Which flight had a refund?"},
		{"The employee handbook is a PDF attachment.", "文档有什么附档？"},
		{"Snapshots are retained for one week for recovery.", "副本找回期限？"},
		{"The contract budget is ten units.", "合约经费是多少？"},
		{"仓库的主分支叫 willow。", "Which branch does the repo use?"},
	}
	for _, c := range cases {
		check(t, a.SaveNote(c.note, Labels{}, ""))
	}
	for _, other := range []string{
		"产品发布已经推迟。", "客户休假一周。", "例会场地改到隔壁楼。",
		"高铁在上海南站换乘。", "The weekly schedule is flexible.", "Contract owner is Morgan.",
		"Email sent successfully.", "Production server runs on the west coast.",
	} {
		check(t, a.SaveNote(other, Labels{}, ""))
	}
	a.restart(t)
	for _, c := range cases {
		hits := localHits(t, a, c.question, 2)
		if len(hits) == 0 || hits[0].Record.Text != c.note && (len(hits) < 2 || hits[1].Record.Text != c.note) {
			var got []string
			for _, hit := range hits {
				got = append(got, hit.Record.Text)
			}
			t.Errorf("paraphrase %q missed %q, got %q", c.question, c.note, got)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatal("network used for phrase expansion")
	}
}

func TestQuestionNoiseAndBoundaries(t *testing.T) {
	a := world().node(t)
	for _, x := range []string{
		"The weekly rota is attached.", "The parcel is on the shelf.",
		"The elephant prefers water.", "这是单号的字形示例。", "用例中的普通发布已完成。",
	} {
		a.note(t, x)
	}
	for _, q := range []string{"Where is the ivory sculpture?", "tracking number", "staging"} {
		if len(localHits(t, a, q, 2)) != 0 {
			t.Errorf("weak or partial phrase matched %q", q)
		}
	}
	for _, q := range []string{"reporepo", "xreporepo", "repo2", "repo_suffix", "érepo", "repox"} {
		if hasPhrase(q, "repo") {
			t.Errorf("matched inside a word: %q", q)
		}
	}
	if !hasPhrase("repo2 then repo!", "repo") || !hasPhrase("用repo做版本记录", "repo") {
		t.Fatal("missed full word")
	}
	if len(localHits(t, a, "the", 2)) == 0 {
		t.Fatal("literal common-word query was suppressed")
	}
}

func TestQuestionsAboutNamedTopicsSuppressUnrelatedPlaces(t *testing.T) {
	a := world().node(t)
	for _, c := range []struct{ subject, original, current, distractor, query string }{
		{"lagoon tour", "Lagoon tour boards at pier 4.", "Lagoon tour cancelled.",
			"Cliff tour boards at pier 5.", "Which pier for the lagoon tour?"},
		{"榕树展览", "榕树展览地点是美术馆。", "榕树展览已延期。",
			"晨光音乐会的地点是纪念馆。", "榕树展览的地点是哪里？"},
	} {
		check(t, a.SaveNote(c.original, Labels{Topic: c.subject}, ""))
		check(t, a.SaveNote(c.current, Labels{Topic: c.subject}, ""))
		check(t, a.SaveNote(c.distractor, Labels{}, ""))
		h := oneHit(t, a, c.query)
		if h.Record.Text != c.current || h.Topic != c.subject {
			t.Fatal("a weak location match displaced a named topic")
		}
	}
	competing := a.note(t, "alternate pier")
	_, err := a.Remember(Note{Kind: "fact", Text: "reservation is disputed", Request: p.RandomID(),
		Links: Links{Conflicts: []string{competing}}})
	check(t, err)
	hits := localHits(t, a, "Which pier for the lagoon tour?", 4)
	for _, hit := range hits {
		if hit.Record.ID == competing && hit.State == "conflicted" {
			return
		}
	}
	t.Fatal("question filtering hid an explicit conflict")
}

func TestExpansionBudgetAndDeterministicProbes(t *testing.T) {
	query := "repo schedule approval price flight launch expense holiday guide location shipment"
	exact := tokens(query, false)
	first := expand(query, exact)
	if len(exact)+len(first.terms) > 32 || len(first.groups) != 6 {
		t.Fatal("unbounded expansion")
	}
	for range 12 {
		another := expand(query, exact)
		if len(another.terms) != len(first.terms) {
			t.Fatal("candidate count varies")
		}
		for term := range another.terms {
			if !first.terms[term] {
				t.Fatal("candidate set varies")
			}
		}
	}
	a := world().node(t)
	var words []string
	for i := range 33 {
		words = append(words, fmt.Sprintf("w%d", i))
	}
	_, err := a.Recall(strings.Join(words, " "), 2)
	want(t, err, p.ErrInvalid)
}

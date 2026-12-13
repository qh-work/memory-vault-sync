package vault

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Short bilingual phrase families bridge common vocabulary changes offline.
// They generate candidates, never assertions. Specific names and team jargon
// belong in a private note's optional aka field. No dictionary is downloaded.
var families = [][]string{
	{"例会", "组会", "周会", "晨会", "团队会议", "站会", "standup", "stand-up", "team meeting", "weekly meeting"},
	{"会议纪要", "会议记录", "会议笔记", "会议摘要", "开会内容", "会议内容", "meeting minutes", "meeting notes", "meeting summary"},
	{"开会", "会议", "碰头", "meeting", "meetings"},
	{"安排", "日程", "排期", "行程", "schedule", "agenda", "itinerary"},
	{"约见", "预约", "appointment", "booking"},
	{"提醒", "提醒事项", "reminder", "remind"},
	{"待办", "任务", "要做", "todo", "to-do", "task", "tasks"},
	{"负责人", "谁管", "谁负责", "对接人", "联系人", "owner", "assignee", "point of contact", "in charge"},
	{"日期", "哪天", "几号", "date", "which day"},
	{"到期", "过期", "有效期", "expiry", "expires", "expiration", "valid until"},
	{"截止", "期限", "最晚", "最后一天", "交付日期", "deadline", "due date", "due by"},
	{"办公时间", "上班", "工作时间", "营业时间", "服务时间", "开门时间", "opening hours", "office hours", "business hours"},
	{"地点", "场地", "地址", "在哪里", "在哪儿", "位置", "location", "venue", "address"},
	{"出差", "差旅", "公务旅行", "business trip", "business travel"},
	{"报销", "费用", "开支", "支出", "花费", "expense", "expenses", "reimbursement", "reimburse"},
	{"发票", "凭证", "收据", "票据", "invoice", "receipt", "receipts"},
	{"预算", "经费", "预算额", "budget", "funding"},
	{"价格", "定价", "售价", "多少钱", "报价", "price", "pricing", "quote"},
	{"付款", "支付", "打款", "结账", "payment", "pay"},
	{"退款", "退费", "退钱", "refund", "refunded"},
	{"合同", "合约", "协议书", "contract", "agreement"},
	{"客户", "顾客", "甲方", "client", "customer"},
	{"客服", "客服人员", "客户支持", "售后", "support desk", "customer service", "customer support"},
	{"联系", "联络", "怎么找", "contact", "reach"},
	{"电话", "手机号", "号码", "phone", "telephone", "mobile"},
	{"邮件", "电邮", "邮箱", "email", "e-mail", "mailbox"},
	{"消息", "留言", "信息通知", "message", "messages", "mail"},
	{"寄送", "邮寄", "发货", "物流", "快递", "delivery", "shipping", "shipment"},
	{"快递单号", "物流单号", "运单号", "tracking number", "tracking code"},
	{"请假", "休假", "假期", "年假", "vacation", "holiday", "leave", "pto"},
	{"高铁", "火车", "动车", "列车", "train", "rail"},
	{"航班", "飞机", "机票", "flight", "airfare"},
	{"住宿", "酒店", "宾馆", "旅馆", "酒店预订", "hotel", "lodging"},
	{"文档", "说明书", "手册", "指南", "文献", "documentation", "docs", "manual", "guide"},
	{"周报", "每周报告", "每周汇报", "weekly report", "weekly update"},
	{"总结", "摘要", "概括", "小结", "概要", "summary", "overview", "recap"},
	{"偏好", "喜欢", "爱用", "习惯", "喜好", "prefer", "prefers", "preference", "preferences", "favorite", "favourite"},
	{"配色", "颜色", "色彩", "色调", "底色", "color", "colors", "colour", "colours", "palette"},
	{"背景", "底色", "背景色", "background"},
	{"主页", "首页", "主页面", "home page", "homepage", "landing page"},
	{"界面", "页面", "网页", "网页端", "ui", "webpage", "screen"},
	{"图标", "标志", "商标", "logo", "icon"},
	{"字体", "字型", "font", "typeface"},
	{"语言", "语种", "language", "locale"},
	{"时区", "时差", "timezone", "time zone"},
	{"格式", "文件类型", "文档类型", "format", "file type"},
	{"附件", "附档", "attachment", "attachments"},
	{"导出", "下载数据", "export", "exported"},
	{"导入", "载入", "import", "imported"},
	{"编码", "字符集", "字符编码", "encoding", "charset"},
	{"仓库", "代码库", "项目库", "版本库", "repo", "repository"},
	{"分支", "branch", "branches"},
	{"发布", "上线", "发版", "推出", "release", "launch", "go live", "rollout"},
	{"部署", "布署", "发布环境", "deploy", "deployed", "deployment"},
	{"测试环境", "预发布", "预生产", "预上线", "验收环境", "staging", "preproduction", "pre-prod", "pre-release", "test environment"},
	{"生产环境", "线上环境", "正式环境", "prod", "production"},
	{"主机", "服务器", "机器", "server", "host"},
	{"地区", "机房", "区域", "地域", "region", "zone", "datacenter"},
	{"存储", "保存", "存放", "储存", "存储位置", "store", "stored", "storage", "save", "saved"},
	{"目录", "路径", "文件夹", "文件位置", "folder", "path", "directory"},
	{"备份", "副本", "backup", "backups", "back up", "snapshot"},
	{"恢复", "还原", "找回", "复原", "restore", "recovery", "recover"},
	{"报错", "错误", "异常", "故障", "问题单", "bug", "error", "failure", "incident"},
	{"修复", "解决方案", "修好", "修正", "fix", "solution", "workaround"},
	{"评审", "审查", "审核", "复核", "review", "audit"},
	{"审批", "批准", "通过审批", "许可", "批准人", "approval", "approve", "approved"},
	{"权限", "授权", "访问权", "permission", "permissions", "access", "authorization"},
	{"进度", "进展", "状态", "做到哪", "progress", "status"},
	{"决定", "决策", "定论", "结论", "decision", "decided"},
	{"取消", "撤销", "作废", "终止", "叫停", "撤回", "cancel", "cancelled", "canceled", "revoked"},
	{"延期", "推迟", "延后", "改期", "顺延", "postponed", "delayed", "rescheduled"},
	{"优先", "优先级", "重要性", "priority", "priorities"},
	{"模型", "大模型", "语言模型", "model", "llm"},
	{"记忆", "笔记", "记录", "memory", "note", "notes"},
	{"素食", "吃素", "不吃肉", "vegetarian", "meatless"},
	{"过敏", "忌口", "不能吃", "allergic", "allergy", "allergies"},
	{"宠物", "猫咪", "狗狗", "pet", "pets"},
}

func wordChar(r rune) bool { return unicode.Is(unicode.Latin, r) || unicode.IsDigit(r) || r == '_' }

// English matches respect word boundaries. CJK words need no spaces.
func hasPhrase(s, phrase string) bool {
	if phrase == "" {
		return false
	}
	if phrase[0] >= utf8.RuneSelf {
		return strings.Contains(s, phrase)
	}
	for offset := 0; offset < len(s); {
		i := strings.Index(s[offset:], phrase)
		if i < 0 {
			return false
		}
		i += offset
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		after, _ := utf8.DecodeRuneInString(s[i+len(phrase):])
		if !wordChar(before) && !wordChar(after) {
			return true
		}
		offset = i + 1
	}
	return false
}

// Skip question filler only when other searchable terms remain. One-word
// queries and literal searches for a sequence of common words still work.
func focusTerms(terms map[string]int) {
	if len(terms) <= 1 {
		return
	}
	filler := func(word string) bool {
		switch word {
		case "a", "an", "the", "in", "at", "that", "this", "be", "been",
			"is", "are", "was", "were", "am", "have", "has", "had", "it",
			"my", "your", "their", "me", "our", "i", "we", "you", "and", "or",
			"did", "do", "does", "to", "of", "for", "from", "on", "by", "with",
			"what", "when", "which", "where", "who", "how", "why", "can", "could",
			"would", "will", "should", "now", "please", "tell", "about",
			"的", "是", "在", "吗", "呢", "有", "什么", "怎么", "哪里", "如何", "我们", "哪个":
			return true
		}
		return false
	}
	for word := range terms {
		if !filler(word) {
			for other := range terms {
				if filler(other) {
					delete(terms, other)
				}
			}
			return
		}
	}
}

type expansion struct {
	terms  map[string]bool
	groups [][]string
}

func expand(query string, exact map[string]int) expansion {
	e := expansion{terms: make(map[string]bool)}
	// Do not also expand a generic word inside a more specific phrase
	// (e.g. "release" in "pre-release", or 发布 in 预发布).
	var triggers []string
	var groups [][]string
	for _, words := range families {
		var trigger string
		for _, w := range words {
			if len(w) > len(trigger) && hasPhrase(query, w) {
				trigger = w
			}
		}
		if trigger != "" {
			triggers = append(triggers, trigger)
			groups = append(groups, words)
		}
	}
	for i, trigger := range triggers {
		if len(e.groups) == 6 {
			break
		}
		if !slices.ContainsFunc(triggers, func(w string) bool {
			return len(w) > len(trigger) && hasPhrase(w, trigger)
		}) {
			e.groups = append(e.groups, groups[i])
		}
	}
	// Interleave the groups, so a long first family cannot consume the
	// entire query. Keep one deterministic index probe per alternate phrase.
	for pos := 0; pos < 12 && len(exact)+len(e.terms) < 32; pos++ {
		for _, group := range e.groups {
			if pos >= len(group) || len(exact)+len(e.terms) == 32 {
				continue
			}
			phrase := group[pos]
			if hasPhrase(query, phrase) {
				continue
			}
			var chosen string
			for t := range tokens(phrase, false) {
				if exact[t] > 0 || e.terms[t] {
					continue
				}
				if chosen == "" || len(t) > len(chosen) || len(t) == len(chosen) && t < chosen {
					chosen = t
				}
			}
			if chosen != "" {
				e.terms[chosen] = true
			}
		}
	}
	return e
}

func (e expansion) matches(text string) int {
	hits := 0
	for _, group := range e.groups {
		if slices.ContainsFunc(group, func(w string) bool { return hasPhrase(text, w) }) {
			hits++
		}
	}
	return hits
}

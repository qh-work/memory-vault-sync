package protocol

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Best-effort prevention for common copy/paste mistakes. This is not a DLP engine.
var sensitive = regexp.MustCompile(`(?i)(mv[12]\.[a-z0-9_-]{16,}|\b[0-9a-f]{64}\b|-----BEGIN [^-]{0,32}PRIVATE KEY-----|(?:^|[\s"'=])(?:/(?:Users|home|private|root|var|tmp)/|[a-z]:[\\/](?:users|documents and settings)[\\/])|(?:gh[pousr]_|github_pat_|sk-(?:proj-)?|xox[baprs]-)[a-z0-9_-]{16,}|AKIA[A-Z0-9]{16}|(?:bearer\s+|(?:password|api[_-]?key|access[_-]?token|secret[_-]?key)\s*[:=]\s*["']?)[^\s"']{6,}|eyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,})`)

func Text(s string, max int) error {
	if len(s) > max || len(strings.TrimSpace(s)) == 0 || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return ErrInvalid
	}
	if sensitive.MatchString(s) {
		return ErrPrivate
	}
	return nil
}

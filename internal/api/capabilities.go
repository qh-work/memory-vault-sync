package api

import (
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

// Capabilities describes the executable, never a peer, account or live grant.
// A host can select a safe adapter before it obtains any profile access.
func Capabilities() object {
	return object{
		"version": p.Version, "protocol": p.ALPN, "default_tools": []string{"recall"},
		"mcp_stdio": object{
			"per_request": mcpVersion, "initialize": "2025-11-25", "per_request_persistent_update": "if_rev",
		},
		"offline_named_notes": object{
			"multiple_clients": true, "agent_or_legacy_topic_update": "read_or_write_current_in_this_process",
			"conditional_edit": object{"read": "--for-edit", "write": "--if-rev", "create": "new", "exact_topic": true},
		},
		"session": object{
			"max_notes": sessionLimit, "ttl_seconds": int(sessionTTL / time.Second),
			"profile": false, "network": false,
		},
		"mail": object{
			"inbox_only": true, "mixed_notes_requires_bridge": true, "auto_import": false,
		},
		"work": object{
			"v": 1, "agent_send": []string{"notice", "request"}, "reply_by_ref": true,
			"signed_answer": object{"v": 1, "admin_op": "answer", "offline": "verify-answer", "model_preview": false},
			"admin_only":    []string{"command", "proposal", "agree", "decline", "withdraw"},
			"memory_hints":  []string{"session", "review"}, "auto_execute": false,
			"max_respondents": v.MaxRespondents,
		},
		"security": object{
			"tls": "1.3", "group": "X25519MLKEM768", "hpke": "MLKEM768X25519",
			"signatures_required": []string{"Ed25519", "ML-DSA-65"},
			"automatic_downgrade": false,
		},
	}
}

// CapabilitySection keeps the default discovery reply within 1 KiB.
// Callers can request one section and its optional details in isolation.
func CapabilitySection(name string) (object, error) {
	section, ok := Capabilities()[name].(object)
	if !ok {
		return nil, p.ErrInvalid
	}
	if name == "mail" {
		section["paired_jsonl_wait_ms_max"] = time.Minute.Milliseconds()
		section["starts_model_turn"] = false
	}
	return section, nil
}

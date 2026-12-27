package audit

import (
	"bytes"
	"encoding/json"
	"strings"

	"fileparcel/internal/ids"
)

// Names in locked folders (DESIGN §7.9). Without the password nobody sees
// what a locked folder contains, and the audit log must not tell it either:
// entries about something in one are listed, searched and exported without
// names. The stored rows keep them (the chain covers them, and they show
// again when the password is removed). An open lock makes no difference: the
// log reads the same for everyone.

// hiddenText stands for a hidden name in the CSV export.
const hiddenText = "(in a locked folder)"

// hiddenRow is an SQL condition on audit_log: the row is about an item in a
// locked folder (not the locked item itself, whose name everyone sees who
// may see the item), a link to one or an archive with one. A failed upload is
// about the folder it was meant for, and its error may name the file; an old
// share.update entry (before v3) does not say what the link leads to. Once
// that folder or link is gone nobody can tell whether it was locked, so both
// are shown without names then.
var hiddenRow = `(CASE WHEN target_type NOT IN ('node', 'share', 'archive') THEN 0
	WHEN ` + hiddenID("target_id") + ` THEN 1
	WHEN action = 'file.upload' AND outcome = 'failure' AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.id = target_id AND n.lock_id IS NULL) THEN 1
	WHEN action = 'share.update' AND json_valid(details) AND json_extract(details, '$.node') IS NULL
		AND NOT EXISTS (SELECT 1 FROM shares s WHERE s.id = target_id) THEN 1
	WHEN target_type = 'node' OR NOT json_valid(details) THEN 0
	WHEN ` + hiddenID("json_extract(details, '$.node')") + ` THEN 1
	ELSE EXISTS (SELECT 1 FROM shares s WHERE s.id = target_id AND ` + hiddenID("s.node_id") + `)
		OR EXISTS (SELECT 1 FROM json_each(details, '$.node_ids') j WHERE ` + hiddenID("j.value") + `) END)`

// hiddenID is the condition that the node (or link) with the id in the SQL
// expression id is in a locked folder, or was when it was deleted for good.
func hiddenID(id string) string {
	return strings.ReplaceAll(`(EXISTS (SELECT 1 FROM nodes n WHERE n.id = $ID AND n.lock_id IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM node_locks l WHERE l.node_id = n.id))
		OR EXISTS (SELECT 1 FROM hidden_names h WHERE h.id = $ID))`, "$ID", id)
}

// nameless are the details whose text never comes from a file or folder.
var nameless = map[string]bool{
	"expires_at": true, "format": true, "kind": true, "mode": true, "need": true, "reason": true, "role": true,
	"state": true, "subject_type": true, "zip_encryption": true,
}

// withoutNames returns details without anything that may be a name: only
// numbers, ids and the texts in nameless stay.
func withoutNames(details json.RawMessage) json.RawMessage {
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(details))
	dec.UseNumber() // sizes stay exact
	if dec.Decode(&m) != nil {
		return json.RawMessage(`{}`)
	}
	var plain func(v any) bool
	plain = func(v any) bool {
		switch v := v.(type) {
		case nil, bool, json.Number:
			return true
		case string:
			prefix, _, ok := strings.Cut(v, "_")
			return ok && ids.Valid(prefix, v)
		case []any:
			for _, x := range v {
				if !plain(x) {
					return false
				}
			}
			return true
		}
		return false
	}
	for k, v := range m {
		if _, text := v.(string); !plain(v) && !(text && nameless[k]) {
			delete(m, k)
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

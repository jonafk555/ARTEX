package db

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"
)

type AgentEvent struct {
	Task, Actor, RunID, CallID, Tool, Stage, Path string
	Conversation                                  int64
}

// AppendAgentEvent seals the original bytes, including empty files. Do not
// accept presealed values or truncate inputs that exceed database limits.
func (d *DB) AppendAgentEvent(ctx context.Context, e AgentEvent, data []byte) error {
	sealed, err := sealSecret(colAgentAudit, "base64:"+base64.StdEncoding.EncodeToString(data))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, err = d.ExecContext(ctx, `INSERT INTO agent_audit_events
 (task_id,conversation_id,actor,run_id,call_id,tool,stage,file_path,byte_count,sha256,payload)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, e.Task, e.Conversation, e.Actor, e.RunID, e.CallID, e.Tool, e.Stage, e.Path, len(data), fmt.Sprintf("%x", sha256.Sum256(data)), sealed)
	return err
}

type FileAuditEvent struct {
	Time   time.Time `json:"time"`
	Stage  string    `json:"stage"`
	Path   string    `json:"path"`
	Bytes  int64     `json:"bytes"`
	SHA256 string    `json:"sha256"`
}

// Only metadata from a uniquely correlated execution may leave the audit store.
func (d *DB) FileAudit(ctx context.Context, a *InterceptAudit) ([]FileAuditEvent, error) {
	if a == nil || a.Correlation != "exact" || a.RunID == "" || a.ToolUseID == "" {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT recorded_at,stage,file_path,byte_count,sha256
 FROM agent_audit_events WHERE run_id=$1 AND call_id=$2 AND file_path<>'' ORDER BY id`, a.RunID, a.ToolUseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FileAuditEvent
	for rows.Next() {
		var f FileAuditEvent
		if err := rows.Scan(&f.Time, &f.Stage, &f.Path, &f.Bytes, &f.SHA256); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

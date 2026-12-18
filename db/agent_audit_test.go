package db

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

func TestAgentAuditEncrypted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()
	e := AgentEvent{RunID: t.Name(), CallID: "file", Stage: "write_verified", Tool: "Write", Path: "/work/report"}
	defer d.Exec("DELETE FROM agent_audit_events WHERE run_id=$1", e.RunID)
	input := []byte(strings.Repeat("sensitive file content\x00", 8192))
	if err = d.AppendAgentEvent(ctx, e, input); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err = d.QueryRow("SELECT payload FROM agent_audit_events WHERE run_id=$1", e.RunID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	got, err := openSecret(colAgentAudit, raw)
	if err != nil || !isEncrypted(raw) || got != "base64:"+base64.StdEncoding.EncodeToString(input) {
		t.Fatal("encrypted snapshot round trip failed")
	}
	a := &InterceptAudit{RunID: e.RunID, ToolUseID: e.CallID, Correlation: "exact"}
	events, err := d.FileAudit(ctx, a)
	if err != nil || len(events) != 1 || events[0].Time.IsZero() || events[0].Bytes != int64(len(input)) {
		t.Fatalf("metadata: %v %v", events, err)
	}
	a.Correlation = "ambiguous"
	if events, _ := d.FileAudit(ctx, a); len(events) != 0 {
		t.Fatal("ambiguous metadata exposed")
	}
}

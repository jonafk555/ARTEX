package intercept

import (
	"context"
	"errors"
	"log/slog"

	"github.com/Autumn-27/artex/db"
)

func (i *Interceptor) AuditEvent(ctx context.Context, tool, stage, path, id string, data []byte) error {
	if i == nil || i.db == nil {
		return errors.New("missing audit store")
	}
	task, actor := taskInfoFromCtx(ctx)
	e := db.AgentEvent{Task: task, Conversation: ConvIDFromContext(ctx), Actor: actor, CallID: id, Tool: tool, Stage: stage, Path: path}
	if tr, _ := ctx.Value(traceKey{}).(*Trace); tr != nil {
		e.RunID = tr.runID
		if id == "" {
			tr.mu.Lock()
			key := tool + ":" + digestInput(data)
			for k, c := range tr.calls {
				if c.key == key {
					if e.CallID != "" || c.ambiguous {
						e.CallID = ""
						break
					}
					e.CallID = k
				}
			}
			tr.mu.Unlock()
		}
	}
	if err := i.db.AppendAgentEvent(ctx, e, data); err != nil {
		slog.Error("agent audit unavailable", "stage", stage, "tool", tool)
		return err
	}
	return nil
}

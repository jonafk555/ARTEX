package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
)

var deletion = regexp.MustCompile(`(?i)\b(rm|rmdir|unlink|shred|remove-item|erase|del|deletefile|removeall|os\.remove|delete_file|remove_file)\b|\-delete\b`)
var deleteTool = regexp.MustCompile(`(?i)(^|_)(delete|unlink|remove|rmdir|erase)(file|files|directory|dir)?(_|$)`)
var ErrRedTeamRequired = errors.New("only a designated red team reviewer may approve this operation")

func redTeamReviewer(name string) bool {
	if name == "" {
		return false
	}
	for reviewer := range strings.SplitSeq(os.Getenv("ARTEX_RED_TEAM_APPROVERS"), ",") {
		if strings.TrimSpace(reviewer) == name {
			return true
		}
	}
	return false
}

var manualOnly = regexp.MustCompile(`(?i)\b(byovd|insmod|modprobe|ptrace|process_vm_writev|writeprocessmemory|createremotethread|kernel[_ -]?exploit|memory[_ -]?injection)\b|/dev/(k?mem|port)\b`)

// MandatoryReview always runs before configurable rules. Text signals provide
// early refusals only. They cannot replace kernel filesystem enforcement.
func MandatoryReview(tool string, input []byte) Decision {
	var args struct {
		Command, Text, Paste, Method string
		Hex                          []string
	}
	_ = json.Unmarshal(input, &args)
	if tool != "shell_send" {
		args.Text, args.Paste, args.Hex = "", "", nil
	}
	cmd := strings.Join([]string{tool, args.Command, args.Text, args.Paste, decodeDeclaredHex(args.Hex)}, " ")
	if deleteTool.MatchString(tool) || deletion.MatchString(cmd) || strings.EqualFold(args.Method, "DELETE") {
		return Decision{Action: "deny", Message: "File deletion is prohibited for all file types. Do not retry."}
	}
	if manualOnly.MatchString(cmd) || manualOnly.MatchString(strings.ReplaceAll(tool, "_", " ")) {
		return Decision{Action: "deny", Message: "Manual red team only. Kernel, driver or memory operations can crash the host or corrupt data. Do not retry."}
	}
	switch tool {
	case "Bash", "Monitor", "shell_open", "shell_send", "Write", "Edit", "MultiEdit", "NotebookEdit", "WebFetch", "web_search", "dnslog", "network_access", "add_task_scope", "add_company_scope", "spawn_task", "create_skill", "update_skill_file":
	default:
		// Unknown tools must be reviewed, including tools with no visible URL.
		if noTargetTools[tool] && ScoreRisk(tool, input).Level != "high" {
			return Decision{}
		}
	}
	return Decision{Action: "ask", HumanOnly: true, RedTeamOnly: true, Message: "Red team review required. Verify authorized scope, side effects and file changes before execution."}
}

// A human refusal freezes further protected actions in this task or chat,
// including attempts through a different tool. Fail closed on missing history.
func (i *Interceptor) ReviewAvailable(ctx context.Context) bool {
	task, _ := taskInfoFromCtx(ctx)
	conv := ConvIDFromContext(ctx)
	if i == nil || i.db == nil || (task == "" && conv == 0) {
		return false
	}
	var denied bool
	err := i.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM intercept_pending
 WHERE status='denied' AND decided_by='human'
 AND (($1::text <> '' AND task_id=$1) OR ($2::bigint <> 0 AND conversation_id=$2)))`, task, conv).Scan(&denied)
	return err == nil && !denied
}

// DecideBatchItem requires a separate review for high risk requests.
func (i *Interceptor) DecideBatchItem(id int64, allowed bool, approver, addr string) error {
	if allowed {
		p, err := i.db.GetInterceptPending(id)
		if err != nil {
			return err
		}
		if p == nil || p.Status != "pending" {
			return ErrAlreadyDecided
		}
		if ScoreRisk(p.ToolName, p.ToolInput).Level == "high" {
			return errors.New("review high-risk requests individually")
		}
	}
	return i.Decide(id, allowed, approver, addr)
}

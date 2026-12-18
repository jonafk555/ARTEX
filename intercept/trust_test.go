package intercept

import "testing"

func TestMandatoryReview(t *testing.T) {
	for _, tc := range []struct{ tool, input, action string }{
		{"shell_send", `{"paste":"unlink item"}`, "deny"},
		{"Bash", `{"command":"/bin/rm example.txt"}`, "deny"},
		{"Monitor", `{"command":"insmod"}`, "deny"},
		{"Bash", `{"command":"echo hello"}`, "ask"},
		{"Edit", `{"file_path":"report"}`, "ask"},
		{"WebFetch", `{"method":"GET"}`, "ask"},
		{"mcp__service__run", `{}`, "ask"},
		{"active_recon", `{}`, "ask"},
		{"unknown_tool", `{}`, "ask"},
		{"DeleteFile", `{"path":"any"}`, "deny"},
		{"kernel_exploit", `{}`, "deny"},
		{"add_hint", `{"text":"rm file"}`, ""},
	} {
		d := MandatoryReview(tc.tool, []byte(tc.input))
		if d.Action != tc.action || (d.Action == "ask" && (!d.HumanOnly || !d.RedTeamOnly || d.TimeoutEnabled)) {
			t.Errorf("%s: %+v", tc.tool, d)
		}
	}
}

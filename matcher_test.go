package main

import "testing"
func TestClaudeNodeArgs(t *testing.T) {
	for _, c := range []struct{ a []string; want bool }{
		{[]string{"node.exe", `C:\Users\Me\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js`}, true},
		{[]string{"node.exe", "@anthropic-ai/claude-code/cli.js"}, true},
		{[]string{"node.exe", "server.js", "@anthropic-ai/claude-code/cli.js"}, false},
		{[]string{"node.exe", "other-claude-code/cli.js"}, false},
		{[]string{"node.exe", "@anthropic-ai/claude-code/cli.js.bak"}, false},
		{[]string{"node.exe"}, false},
	} { if got := claudeNodeArgs(c.a); got != c.want { t.Errorf("%v: %v != %v", c.a, got, c.want) } }
}
func TestClaudeExecutable(t *testing.T) {
	for _, s := range []string{"Claude.exe", "claude-code.exe", "CLAUDE-DESKTOP.EXE"} { if !claudeExecutable(s) { t.Errorf("missed %s", s) } }
	for _, s := range []string{"codex.exe", "node.exe", "ChatGPT.exe", "claudeguard.exe", "Claude.exe.bak"} { if claudeExecutable(s) { t.Errorf("false match %s", s) } }
}
func TestDesktopHelper(t *testing.T) {
	for _, c := range []struct{ path string; want bool }{
		{`C:\Users\u\AppData\Local\AnthropicClaude\app-1.2\chrome_crashpad_handler.exe`, true},
		{`C:\Users\u\AppData\Local\Claude\app-1.2\crashpad_handler.exe`, true},
		{`C:\Program Files\Google\Chrome\Application\chrome_crashpad_handler.exe`, false},
		{`C:\Users\u\AppData\Local\Claude\node.exe`, false},
	} { if got := claudeDesktopHelper(c.path); got != c.want { t.Errorf("%s: %v != %v", c.path, got, c.want) } }
}
func TestNodeOptions(t *testing.T) {
	script := `C:\npm\node_modules\@anthropic-ai\claude-code\cli.js`
	for _, c := range []struct{ a []string; want bool }{
		{[]string{"node.exe", "--no-warnings", script}, true},
		{[]string{"node.exe", "--", script}, true},
		{[]string{"node.exe", "--eval", script}, false},
		{[]string{"node.exe", "codex.js", script}, false},
	} { if got := claudeNodeArgs(c.a); got != c.want { t.Errorf("%v: %v != %v", c.a, got, c.want) } }
}

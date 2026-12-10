package main

import "strings"

func normalized(p string) string { return strings.ToLower(strings.ReplaceAll(p, `\${t}, `/`)) }

// Recognize only the actual script argument; never a later argument to another script.
func claudeNodeArgs(args []string) bool {
	for i := 1; i < len(args); i++ {
		p := normalized(args[i])
		switch p {
		case "--":
			if i+1 >= len(args) { return false }
			p = normalized(args[i+1])
		case "--no-warnings", "--enable-source-maps", "--trace-warnings", "--no-deprecation":
			continue
		default:
			if strings.HasPrefix(p, "-") { return false }
		}
		p = strings.TrimPrefix(p, "./")
		for _, s := range []string{"@anthropic-ai/claude-code/cli.js", "@anthropic-ai/claude-code/cli-wrapper.cjs"} {
			if p == s || strings.HasSuffix(p, "/"+s) { return true }
		}
		return false
	}
	return false
}
func claudeExecutable(name string) bool {
	switch strings.ToLower(name) {
	case "claude.exe", "claude-code.exe", "claude-desktop.exe", "claude-code-win32-x64.exe", "claude-code-win32-arm64.exe":
		return true
	}
	return false
}
func claudeDesktopHelper(path string) bool {
	p := normalized(path)
	if !strings.Contains(p, "/anthropicclaude/") && !strings.Contains(p, "/claude-desktop/") && !strings.Contains(p, "/local/claude/") && !strings.Contains(p, "/windowsapps/claude_") && !strings.Contains(p, "/windowsapps/anthropic.claude_") {
		return false
	}
	for _, name := range []string{"chrome_crashpad_handler.exe", "crashpad_handler.exe", "claude-helper.exe"} {
		if strings.HasSuffix(p, "/"+name) { return true }
	}
	return false
}

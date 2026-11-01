# Witness for AI coding assistants

Witness can approve or block every action an AI coding assistant takes: running a command, writing a file, fetching a web page, calling an MCP tool. It uses each assistant's own **hook** feature, which runs a program before and after every tool call. That program is `hooks/witness-hook.mjs`.

| Assistant | Hook used | Can block? |
|---|---|---|
| Claude Code | `PreToolUse` / `PostToolUse` | Yes |
| Gemini CLI | `BeforeTool` / `AfterTool` | Yes |
| Kiro CLI | `preToolUse` / `postToolUse` (custom agents) | Yes |
| Kiro IDE, Google Antigravity | No pre-action hook; use the MCP gateway (roadmap) | Not yet |

Assistants change their hook formats from time to time. The hook reads the common field names (`tool_name`, `tool_input`, `session_id`) and blocks with exit code 2, which all three document. Check each vendor's current documentation when rolling out.

## 1. Run Witness

```bash
npm run build
WITNESS_API_KEY=choose-a-key npm run serve:witness -- --policy examples/coding-agents/policy.json --data ./data/coding
```

Open http://127.0.0.1:3001 and sign in with the key. Edit `examples/coding-agents/policy.json` first: it covers the built-in tools of all three assistants, treats any other tool (including MCP tools) as able to execute, and protects agent configuration, CI workflows and Witness itself.

## 2. Connect the assistant

Set these in the environment where the assistant runs (for teams, through managed settings or device management):

```bash
WITNESS_URL=http://127.0.0.1:3001
WITNESS_API_KEY=choose-a-key
WITNESS_AGENT_ID=coding-agent
```

Replace `/path/to` with where the repository lives. The hook allows up to 150 seconds so a person can approve sensitive actions in the console.

### Claude Code: `.claude/settings.json` (or managed settings)

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "node /path/to/hooks/witness-hook.mjs", "timeout": 150 }] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "node /path/to/hooks/witness-hook.mjs", "timeout": 30 }] }
    ]
  }
}
```

Use managed (organisation) settings so developers can't remove the hook, and keep `.claude/` itself protected: the default policy already blocks agents from editing it.

### Gemini CLI: `settings.json`

```json
{
  "hooks": {
    "BeforeTool": [
      { "matcher": ".*", "hooks": [{ "type": "command", "command": "node /path/to/hooks/witness-hook.mjs", "timeout": 150000 }] }
    ],
    "AfterTool": [
      { "matcher": ".*", "hooks": [{ "type": "command", "command": "node /path/to/hooks/witness-hook.mjs --event post" }] }
    ]
  }
}
```

### Kiro CLI: custom agent configuration

```json
{
  "hooks": {
    "preToolUse": [{ "matcher": "*", "command": "node /path/to/hooks/witness-hook.mjs" }],
    "postToolUse": [{ "matcher": "*", "command": "node /path/to/hooks/witness-hook.mjs --event post" }]
  }
}
```

## What developers see

- Normal work is unaffected: reads, searches and ordinary edits are allowed and recorded.
- Editing agent instructions (`CLAUDE.md`, `.claude/`, `.kiro/` …), CI workflows or Witness's own files is refused with a clear reason.
- Scheduled jobs and background processes wait for approval in the console.
- After the assistant reads a web page or MCP result containing prompt injection, it is told so, and risky actions in that session need approval or are refused.
- Three serious refusals within ten minutes freeze the agent until someone unfreezes it in the console.

## Keep Witness out of the agent's reach

Witness refuses commands that touch its records, API or the agent's own configuration, including through scripting languages (`python -c`, `node -e`, PowerShell and similar). Command inspection can still be evaded by a determined agent (encoded or multi-step commands), so it is not the last line of defence:

- Run Witness on another machine or container, or under a separate account, so the assistant's user account has **no file access** to Witness's data folder.
- Install the hook through **managed settings** that developers and agents cannot edit.
- Today one key serves agents and people alike, so an agent holding it could also sign in to the console. Keep the key in the hook's environment, out of the agent's reach, until separate keys per role arrive with single sign-on (roadmap).

## Options

| Flag | Meaning |
|---|---|
| `--agent ID` | Agent identity in the policy (default `WITNESS_AGENT_ID` or `coding-agent`). Use one per team or per developer for separate limits and freezes. |
| `--event pre\|post` | Force the hook stage when the assistant doesn't name it. |
| `--server URL` | Witness address (default `WITNESS_URL`). |
| `--fail-open` | Allow actions if Witness is unreachable. For trials only: the default refuses (fail-closed). |
| `--untrusted-tools REGEX` | Tools whose output is scanned for prompt injection (default web fetch/search, browser and `mcp__*` tools). |

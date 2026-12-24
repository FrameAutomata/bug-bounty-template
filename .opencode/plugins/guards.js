// OpenCode runs no Claude Code hooks. This plugin runs the same two guard scripts
// before every tool call, and builds the permissions and agents from .claude/, so
// that both harnesses follow one set of files.
//
// opencode.json denies everything but reading. Only this plugin opens it up, so if
// it does not load, nothing can be run or sent.
import { spawnSync } from "node:child_process"
import { readFileSync, readdirSync } from "node:fs"
import { dirname, join, relative, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const root = join(dirname(fileURLToPath(import.meta.url)), "../..")

// Every other tool is taken for an MCP server's.
const BUILTIN = new Set([
  "apply_patch", "bash", "codesearch", "edit", "glob", "grep", "invalid", "list", "lsp",
  "question", "read", "skill", "task", "todoread", "todowrite", "webfetch", "websearch",
  "write",
])
// Agents OpenCode runs beside a session's own, which must not take its name.
const HOUSEKEEPING = new Set(["compaction", "summary", "title"])

const read = (path) => readFileSync(join(root, path), "utf8")
const list = (text) => (text ?? "").split(",").map((item) => item.trim()).filter(Boolean)

function guard(command, args, call) {
  const run = spawnSync(command, args, {
    input: JSON.stringify(call),
    encoding: "utf8",
    env: { ...process.env, CLAUDE_PROJECT_DIR: root },
    timeout: 90_000,
  })
  // Anything but a clean pass blocks, a guard that could not run included.
  if (run.status !== 0) {
    throw new Error((run.stderr || run.error?.message || "the guard did not run").trim())
  }
}

// .claude/settings.json in OpenCode's terms. The last matching rule wins.
function permissions(settings) {
  const bash = { "*": "ask" }
  const edit = { "*": "allow" }
  const tools = {}
  for (const effect of ["allow", "ask", "deny"]) {
    for (const rule of settings.permissions?.[effect] ?? []) {
      let found
      if ((found = rule.match(/^Bash\((.*)\)$/))) bash[found[1]] = effect
      else if ((found = rule.match(/^Edit\(\/(.*)\)$/))) edit[found[1].replace("**", "*")] = effect
      else if ((found = rule.match(/^mcp__(.+?)__(.+)$/))) tools[`${found[1]}_${found[2]}`] = effect
      else throw new Error(`guards: no OpenCode form for the permission rule ${rule}`)
    }
  }
  edit[".opencode/*"] = "ask"
  edit["opencode.json"] = "ask"
  const skill = { "*": "allow" }
  for (const [plugin, on] of Object.entries(settings.enabledPlugins ?? {})) {
    if (!on) skill[plugin.split("@")[0]] = "deny"
  }
  return {
    "*": "ask",
    read: { "*": "allow", "*.env": "ask" },
    glob: "allow", grep: "allow", list: "allow", question: "allow", task: "allow",
    todowrite: "allow",
    skill, edit, bash, ...tools,
  }
}

// One subagent per file in .claude/agents. It only ever denies more than the
// session does.
function agents(models, servers) {
  const found = {}
  for (const file of readdirSync(join(root, ".claude/agents"))) {
    if (!file.endsWith(".md")) continue
    const [, head, prompt] = read(`.claude/agents/${file}`).match(/^---\n(.*?)\n---\n(.*)$/s)
    const meta = Object.fromEntries(head.split("\n").map((line) => {
      const colon = line.indexOf(":")
      return [line.slice(0, colon), line.slice(colon + 1).trim()]
    }))
    const tier = meta.model.split("-")[1] // claude-<tier>-...
    if (!models[tier]) throw new Error(`guards: .opencode/models.json has no "${tier}"`)

    const permission = {}
    if (meta.tools) {
      const tools = list(meta.tools)
      const needs = {
        bash: ["Bash"], edit: ["Edit", "Write"], skill: ["Skill"], task: ["Agent"],
        webfetch: ["WebFetch"], websearch: ["WebSearch"],
      }
      for (const [key, names] of Object.entries(needs)) {
        if (!names.some((name) => tools.includes(name))) permission[key] = "deny"
      }
      for (const server of servers) {
        if (!tools.some((tool) => tool.startsWith(`mcp__${server}__`))) {
          permission[`${server}_*`] = "deny"
        }
      }
    }
    for (const name of list(meta.disallowedTools)) {
      const mcp = name.match(/^mcp__(.+?)__(.+)$/)
      if (mcp) permission[`${mcp[1]}_${mcp[2]}`] = "deny"
      else if (name === "Agent") permission.task = "deny"
    }
    found[meta.name] = {
      description: meta.description, mode: "subagent", prompt, permission, ...models[tier],
    }
  }
  return found
}

export const Guards = async ({ directory }) => {
  const sessions = new Map() // session id -> agent name
  let servers = []

  return {
    config: async (config) => {
      const settings = JSON.parse(read(".claude/settings.json"))
      const models = JSON.parse(read(".opencode/models.json"))
      // Named as OpenCode names them in tool ids; longest first, to match by prefix.
      servers = Object.keys(config.mcp ?? {})
        .map((name) => name.replace(/[^A-Za-z0-9_-]/g, "_"))
        .sort((a, b) => b.length - a.length)
      const added = agents(models, servers)
      config.agent = { ...config.agent, ...added }
      config.agent.build = { ...config.agent.build, ...models.main }
      // Last: whatever fails above leaves the session locked.
      config.permission = permissions(settings)
    },

    "chat.params": async ({ sessionID, agent }) => {
      const name = typeof agent === "string" ? agent : agent?.name
      if (!HOUSEKEEPING.has(name)) sessions.set(sessionID, name)
    },

    "tool.execute.before": async ({ tool, sessionID }, { args }) => {
      let call
      if (tool === "bash") {
        const cwd = resolve(directory, args.workdir ?? ".")
        if (/^\.(claude|opencode)(\/|$)/.test(relative(root, cwd))) {
          throw new Error("guards: run commands from the project folder, not from its settings")
        }
        call = { tool_name: "Bash", tool_input: { command: args.command }, cwd }
      } else if (tool === "webfetch") {
        call = { tool_name: "WebFetch", tool_input: args }
      } else if (BUILTIN.has(tool)) {
        return
      } else {
        const server = servers.find((name) => tool.startsWith(`${name}_`))
        const name = server ? `mcp__${server}__${tool.slice(server.length + 1)}` : `mcp__other__${tool}`
        call = { tool_name: name, tool_input: args }
      }
      const agent = sessions.get(sessionID)
      if (agent) call.agent_type = agent

      guard("bash", [join(root, ".claude/hooks/scope-guard")], call)
      if (call.tool_name === "Bash" || call.tool_name.startsWith("mcp__burp__")) {
        guard("python3", ["-I", join(root, ".claude/hooks/traffic-guard")], call)
      }
    },
  }
}

// OpenCode runs no Claude Code hooks. This plugin, for OpenCode 2, runs the ones
// .claude/settings.json names before every tool call, and builds the permissions and
// agents from .claude/, so that both harnesses follow one set of files.
//
// opencode.json denies everything but reading. Only this plugin opens it up, so if
// it does not load, nothing can be run or sent.
import { spawn } from "node:child_process"
import { readFileSync, readdirSync } from "node:fs"
import { dirname, join, relative, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const root = join(dirname(fileURLToPath(import.meta.url)), "../..")

// Tools that no hook covers and that send nothing to a target by themselves. What is
// neither here, nor a shell, webfetch or MCP call, is refused: Code Mode (`execute`)
// has a fetch of its own, a session can move out of this folder, and new releases add
// more.
const UNGUARDED = new Set([
  "edit", "glob", "grep", "patch", "question", "read", "skill", "subagent", "todowrite",
  "websearch", "write",
])
// OpenCode's own agents that are opened up beside those of .claude/agents. The others,
// `explore` among them, can only read.
const OWN_AGENTS = ["build", "general", "plan"]

const read = (path) => readFileSync(join(root, path), "utf8")
const list = (text) => (text ?? "").split(",").map((item) => item.trim()).filter(Boolean)
const rule = (action, resource, effect) => ({ action, resource, effect })
// OpenCode's name for an MCP server in tool ids.
const toolPrefix = (server) => server.replace(/[^A-Za-z0-9_-]/g, "_")

function modelRef(model, variant) {
  const slash = model.indexOf("/")
  return {
    providerID: model.slice(0, slash), id: model.slice(slash + 1), ...(variant && { variant }),
  }
}

// Runs a hook command of .claude/settings.json as Claude Code would, and fails
// unless it passes: a guard that could not run blocks too.
function guard(hook, call) {
  return new Promise((pass, block) => {
    const run = spawn("bash", ["-c", hook.command], {
      env: { ...process.env, CLAUDE_PROJECT_DIR: root },
      stdio: ["pipe", "ignore", "pipe"],
      detached: true, // a group of its own, to be stopped whole
    })
    let said = ""
    const timer = setTimeout(() => {
      process.kill(-run.pid, "SIGKILL")
      block(new Error("guards: a guard timed out"))
    }, (hook.timeout ?? 90) * 1000)
    run.stderr.on("data", (data) => (said += data))
    run.stdin.on("error", () => {}) // it may stop before reading
    run.on("error", block)
    run.on("close", (status) => {
      clearTimeout(timer)
      if (status === 0) pass()
      else block(new Error(said.trim() || "guards: the guard did not run"))
    })
    run.stdin.end(JSON.stringify(call))
  })
}

// .claude/settings.json in OpenCode's terms. The last matching rule wins.
function permissions(settings, servers, directory) {
  const rules = [
    rule("*", "*", "deny"),
    rule("read", "*", "allow"),
    rule("read", "*.env", "ask"),
    rule("read", "*.env.*", "ask"),
    rule("read", "*.env.example", "allow"),
    ...["edit", "glob", "grep", "question", "skill", "subagent", "todowrite"]
      .map((action) => rule(action, "*", "allow")),
    ...["external_directory", "shell", "webfetch", "websearch",
      ...servers.map((server) => `${server}_*`)]
      .map((action) => rule(action, "*", "ask")),
  ]
  for (const effect of ["allow", "ask", "deny"]) {
    for (const text of settings.permissions?.[effect] ?? []) {
      let found
      if ((found = text.match(/^Bash\((.*)\)$/))) rules.push(rule("shell", found[1], effect))
      else if ((found = text.match(/^Edit\(\/(.*)\)$/))) {
        // OpenCode names a file from the folder it was started in, or in full.
        const path = join(root, found[1].replace("**", "*"))
        rules.push(rule("edit", relative(directory, path), effect), rule("edit", path, effect))
      } else if ((found = text.match(/^mcp__(.+?)__(.+)$/))) {
        rules.push(rule(`${found[1]}_${found[2]}`, "*", effect))
      } else throw new Error(`guards: no OpenCode form for the permission rule ${text}`)
    }
  }
  for (const [plugin, on] of Object.entries(settings.enabledPlugins ?? {})) {
    if (!on) rules.push(rule("skill", plugin.split("@")[0], "deny"))
  }
  // OpenCode's own: `report` publishes a bug as a GitHub issue, which no finding may
  // become, and `browser` is for tools that stay locked.
  rules.push(rule("skill", "report", "deny"), rule("skill", "browser", "deny"))
  return rules
}

// One subagent per file in .claude/agents. It only ever denies more than the
// session does.
function agents(models, servers) {
  const found = {}
  for (const file of readdirSync(join(root, ".claude/agents"))) {
    if (!file.endsWith(".md")) continue
    const [, head, system] = read(`.claude/agents/${file}`).match(/^---\n(.*?)\n---\n(.*)$/s)
    const meta = Object.fromEntries(head.split("\n").map((line) => {
      const colon = line.indexOf(":")
      return [line.slice(0, colon), line.slice(colon + 1).trim()]
    }))
    const tier = models[meta.model.split("-")[1]] // claude-<tier>-...
    if (!tier) throw new Error(`guards: .opencode/models.json has no model for ${meta.model}`)

    const denied = []
    if (meta.tools) {
      const tools = list(meta.tools)
      const needs = {
        shell: ["Bash"], edit: ["Edit", "Write"], skill: ["Skill"], subagent: ["Agent"],
        webfetch: ["WebFetch"], websearch: ["WebSearch"],
      }
      for (const [action, names] of Object.entries(needs)) {
        if (!names.some((name) => tools.includes(name))) denied.push(action)
      }
      for (const server of servers) {
        if (!tools.some((tool) => tool.startsWith(`mcp__${server}__`))) denied.push(`${server}_*`)
      }
    }
    for (const name of list(meta.disallowedTools)) {
      const mcp = name.match(/^mcp__(.+?)__(.+)$/)
      if (mcp) denied.push(`${mcp[1]}_${mcp[2]}`)
      else if (name === "Agent") denied.push("subagent")
    }
    found[meta.name] = {
      description: meta.description, mode: "subagent", system,
      model: modelRef(tier.model, tier.variant),
      denied: denied.map((action) => rule(action, "*", "deny")),
    }
  }
  return found
}

export default {
  id: "guards",
  async setup(ctx) {
    const settings = JSON.parse(read(".claude/settings.json"))
    const models = JSON.parse(read(".opencode/models.json"))
    const config = JSON.parse(read("opencode.json"))
    const hooks = settings.hooks.PreToolUse.flatMap(({ matcher, hooks }) =>
      hooks.map((hook) => ({ ...hook, matcher: new RegExp(matcher) })))
    let servers = []

    // OpenCode 2 ignores the whitelists of opencode.json.
    await ctx.model.transform((editor) => {
      for (const { providerID, id } of editor.list()) {
        if (!config.provider[providerID]?.whitelist?.includes(id)) editor.remove(providerID, id)
      }
    })

    let registration
    const register = async () => {
      const { data } = await ctx.mcp.list()
      // Longest first, to match by prefix.
      servers = data.map(({ name }) => toolPrefix(name)).sort((a, b) => b.length - a.length)
      const session = permissions(settings, servers, ctx.location.directory)
      const added = agents(models, servers)
      await registration?.dispose()
      registration = await ctx.agent.transform((editor) => {
        for (const id of OWN_AGENTS) {
          editor.update(id, (agent) => {
            // What OpenCode denies this agent in particular, it stays denied.
            const denied = agent.permissions.filter((own) =>
              own.effect === "deny" && own.action !== "*")
            agent.permissions.push(...session, ...denied)
            if (id === "build") agent.model = modelRef(config.model, models.main.variant)
          })
        }
        for (const [id, { denied, ...fields }] of Object.entries(added)) {
          editor.update(id, (agent) => {
            Object.assign(agent, fields)
            agent.permissions.push(...session, ...denied)
          })
        }
      })
    }
    // Lists the agents from the start. They stay locked, since OpenCode applies
    // opencode.json after every plugin's setup.
    await register()

    // By the first prompt all of that is in place, and the last rule wins. Checked each
    // time, because a reload can change the order or the servers.
    let turn = Promise.resolve()
    const open = async () => {
      const [{ data: agent }, { data: now }] = await Promise.all([
        ctx.agent.get({ agentID: "build" }), ctx.mcp.list(),
      ])
      // The `report` rule ends the session's. After it may come only what denies more.
      const ours = agent.permissions.findLastIndex(({ action, resource, effect }) =>
        action === "skill" && resource === "report" && effect === "deny")
      const last = ours >= 0 &&
        agent.permissions.slice(ours).every(({ effect }) => effect === "deny")
      const known = now.every(({ name }) => servers.includes(toolPrefix(name)))
      if (!last || !known) await register()
    }
    await ctx.session.hook("prompt", () => (turn = turn.catch(() => {}).then(open)))

    await ctx.tool.hook("execute.before", async ({ tool, input, agent }) => {
      if (UNGUARDED.has(tool)) return
      let call
      if (tool === "shell") {
        if (typeof input?.command !== "string") throw new Error("guards: no command to check")
        const cwd = resolve(ctx.location.directory, input.workdir ?? ".")
        call = { tool_name: "Bash", tool_input: { command: input.command }, cwd }
      } else if (tool === "webfetch") {
        call = { tool_name: "WebFetch", tool_input: input }
      } else {
        const server = servers.find((name) => tool.startsWith(`${name}_`))
        if (!server) throw new Error(`guards: ${tool} is not a tool the guards can check`)
        call = { tool_name: `mcp__${server}__${tool.slice(server.length + 1)}`, tool_input: input }
      }
      if (agent) call.agent_type = agent

      const due = hooks.filter((hook) => hook.matcher.test(call.tool_name))
      if (!due.length) throw new Error(`guards: no hook covers ${call.tool_name}`)
      const failed = (await Promise.allSettled(due.map((hook) => guard(hook, call))))
        .find((result) => result.status === "rejected")
      if (failed) throw failed.reason
    })
  },
}

#!/usr/bin/env node
/**
 * MCP stdio 适配器（可选）：把门禁判定暴露给任意 MCP 客户端
 * （Claude Code / Cursor / 其他支持 MCP 的 agent）。
 *
 * 用途：agent 在真正调用危险工具之前，先问一句 `guardrail_check(tool, arguments)`，
 * 拿到 {action: allow|ask|deny, rule, why, enforced} 再决定是否继续。
 *
 * 传输：stdin/stdout 逐行 JSON-RPC 2.0（MCP stdio 传输约定）。
 * 纪律：
 *   · stdout 只输出 JSON-RPC 消息；日志与错误一律走 stderr；
 *   · 判定事实永远来自同一份规则表与 state/，不在适配层另写规则；
 *   · 审计失败不影响判定返回（与 DSH 插件一致）。
 *
 * 用法（Claude Code / Cursor 配置）：
 *   { "mcpServers": { "guardrail": { "command": "node",
 *       "args": ["/绝对路径/guardrail-kit/bin/mcp-guardrail.mjs"] } } }
 */
import { createInterface } from 'node:readline'

import { KIT_VERSION, RULES_VERSION, evaluate, reasonFor } from '../src/rules.mjs'
import { loadState } from '../src/state.mjs'
import { audit } from '../src/audit.mjs'

const PROTOCOL_VERSION = '2024-11-05'
const SERVER_NAME = 'guardrail-kit'

const CHECK_TOOL = {
  name: 'guardrail_check',
  description:
    'Check a prospective agent tool call against the guardrail rule table before running it. ' +
    'Returns {action: allow|ask|deny, rule, why, evidence, enforced, mode}. ' +
    'Dry-run by default: action is still the rule verdict, enforced=false means nothing is blocked.',
  inputSchema: {
    type: 'object',
    properties: {
      tool: {
        type: 'string',
        description: 'Tool name the agent is about to call (e.g. bash, write_file, apply_patch).',
      },
      arguments: {
        type: 'object',
        description: 'The exact arguments object that would be passed to the tool.',
        additionalProperties: true,
      },
    },
    required: ['tool'],
    additionalProperties: false,
  },
}

function emit(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`)
}

function reply(id, result) {
  emit({ jsonrpc: '2.0', id, result })
}

function fail(id, code, message) {
  emit({ jsonrpc: '2.0', id: id === undefined ? null : id, error: { code, message } })
}

function check(tool, args) {
  const exec = {
    name: String(tool || ''),
    arguments: args && typeof args === 'object' ? args : {},
  }
  const state = loadState()
  const opts = {
    allowHosts: state.allowHosts,
    phase: state.phase,
    protectedPaths: state.protectedPaths,
    protectedAllow: state.protectedAllow,
  }
  const { matches, verdict } = evaluate(exec, opts)
  const enforced = state.mode === 'enforce'
  const result = {
    tool: exec.name,
    action: verdict ? verdict.action : 'allow',
    rule: verdict ? verdict.id : null,
    title: verdict ? verdict.title : null,
    why: verdict ? reasonFor(verdict) : '',
    evidence: verdict ? verdict.evidence : null,
    enforced,
    mode: state.mode,
    phase: state.phase,
    matches: matches.map((match) => ({
      id: match.id,
      action: match.action,
      title: match.title,
      evidence: match.evidence,
    })),
    rulesVersion: RULES_VERSION,
    nextStep: verdict
      ? 'Agent prepares, human executes: 先用 receipt plan / receipt_dry_run 备齐预检与备份，再由人工执行 receipt run --execute'
      : '',
    note: enforced
      ? verdict
        ? 'enforce：这条调用应被拦截/询问'
        : 'enforce：未命中任何规则，放行'
      : verdict
        ? 'dry-run：仅记录，不会真的拦截；要启用拦截请把 state/mode.json 改为 enforce'
        : 'dry-run：未命中任何规则',
  }
  try {
    audit({
      source: 'mcp',
      tool: exec.name,
      action: result.action,
      rule: result.rule,
      enforced,
      mode: state.mode,
    })
  } catch {
    /* 审计失败不影响判定 */
  }
  return result
}

function handle(message) {
  if (!message || typeof message !== 'object') {
    fail(null, -32600, 'Invalid Request')
    return
  }
  const { id, method, params } = message
  if (typeof method !== 'string') {
    fail(id, -32600, 'Invalid Request')
    return
  }

  // 通知（没有 id）不需要回复
  const isNotification = id === undefined || id === null

  switch (method) {
    case 'initialize':
      if (isNotification) return
      reply(id, {
        protocolVersion: (params && params.protocolVersion) || PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: SERVER_NAME, version: KIT_VERSION },
      })
      return
    case 'notifications/initialized':
      return
    case 'ping':
      if (isNotification) return
      reply(id, {})
      return
    case 'tools/list':
      if (isNotification) return
      reply(id, { tools: [CHECK_TOOL] })
      return
    case 'tools/call': {
      if (isNotification) return
      const name = params && params.name
      if (name !== CHECK_TOOL.name) {
        fail(id, -32602, `未知工具：${name}（只提供 ${CHECK_TOOL.name}）`)
        return
      }
      const args = (params && params.arguments) || {}
      if (typeof args.tool !== 'string' || !args.tool) {
        fail(id, -32602, 'arguments.tool 必须是非空字符串')
        return
      }
      const result = check(args.tool, args.arguments)
      reply(id, {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        structuredContent: result,
        isError: false,
      })
      return
    }
    default:
      if (isNotification) return
      fail(id, -32601, `Method not found: ${method}`)
  }
}

function main() {
  const argv = process.argv.slice(2)
  if (argv.includes('--version')) {
    console.log(`guardrail-kit ${KIT_VERSION}（MCP ${PROTOCOL_VERSION}）`)
    process.exit(0)
  }
  if (argv.includes('--help')) {
    console.error('用法：node bin/mcp-guardrail.mjs   # MCP stdio 服务器；stdout 只输出 JSON-RPC')
    process.exit(0)
  }

  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity })
  rl.on('line', (line) => {
    const text = line.trim()
    if (!text) return
    let message
    try {
      message = JSON.parse(text)
    } catch (err) {
      fail(null, -32700, `Parse error: ${String((err && err.message) || err)}`)
      return
    }
    try {
      handle(message)
    } catch (err) {
      fail(message && message.id, -32603, `Internal error: ${String((err && err.message) || err)}`)
    }
  })
  rl.on('close', () => process.exit(0))
}

main()

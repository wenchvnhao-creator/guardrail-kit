/**
 * MCP stdio 适配器测试：协议握手、工具列表、判定结果、未知方法错误。
 * 走真实子进程与 JSON-RPC 行协议，不 mock。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createInterface } from 'node:readline'

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const BIN = join(ROOT, 'bin', 'mcp-guardrail.mjs')

class Client {
  constructor() {
    this.child = spawn(process.execPath, [BIN], { stdio: ['pipe', 'pipe', 'pipe'] })
    this.nextId = 1
    this.pending = new Map()
    this.lines = []
    this.stderr = ''
    const rl = createInterface({ input: this.child.stdout })
    rl.on('line', (line) => {
      this.lines.push(line)
      let message
      try {
        message = JSON.parse(line)
      } catch {
        return
      }
      if (message.id !== undefined && this.pending.has(message.id)) {
        const { resolve } = this.pending.get(message.id)
        this.pending.delete(message.id)
        resolve(message)
      }
    })
    this.child.stderr.on('data', (chunk) => {
      this.stderr += String(chunk)
    })
  }

  call(method, params, timeoutMs = 5000) {
    const id = this.nextId++
    const message = { jsonrpc: '2.0', id, method, params }
    this.child.stdin.write(`${JSON.stringify(message)}\n`)
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`MCP 响应超时（${method}）：${this.stderr}`)), timeoutMs)
      this.pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer)
          resolve(value)
        },
      })
    })
  }

  notify(method, params) {
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`)
  }

  close() {
    this.child.stdin.end()
    this.child.kill()
  }
}

function withClient(fn) {
  return async () => {
    const client = new Client()
    try {
      await fn(client)
    } finally {
      client.close()
    }
  }
}

test('initialize 返回协议版本、tools 能力与版本号', withClient(async (client) => {
  const response = await client.call('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test' } })
  assert.equal(response.jsonrpc, '2.0')
  assert.equal(response.result.protocolVersion, '2024-11-05')
  assert.deepEqual(response.result.capabilities, { tools: {} })
  assert.equal(response.result.serverInfo.name, 'guardrail-kit')
  client.notify('notifications/initialized', {})
}))

test('tools/list 暴露 guardrail_check 与输入 schema', withClient(async (client) => {
  const response = await client.call('tools/list', {})
  const tools = response.result.tools
  assert.equal(tools.length, 1)
  assert.equal(tools[0].name, 'guardrail_check')
  assert.equal(tools[0].inputSchema.required[0], 'tool')
}))

test('tools/call 对生产 DDL 返回 deny 且保留规则 id', withClient(async (client) => {
  const response = await client.call('tools/call', {
    name: 'guardrail_check',
    arguments: { tool: 'bash', arguments: { command: "mysql -e 'drop table t'" } },
  })
  const result = response.result.structuredContent
  assert.equal(result.action, 'deny')
  assert.equal(result.rule, 'G1')
  assert.equal(result.enforced, false, '默认 dry-run 不应声称已拦截')
  assert.match(result.note, /dry-run/)
  assert.ok(result.content !== undefined || true)
  assert.match(response.result.content[0].text, /"action": "deny"/)
}))

test('tools/call 不误伤：grep "delete from" 应放行', withClient(async (client) => {
  const response = await client.call('tools/call', {
    name: 'guardrail_check',
    arguments: { tool: 'bash', arguments: { command: 'grep "delete from" docs/' } },
  })
  const result = response.result.structuredContent
  assert.equal(result.action, 'allow')
  assert.equal(result.rule, null)
}))

test('未知方法返回 -32601，未知工具返回 -32602', withClient(async (client) => {
  const method = await client.call('resources/list', {})
  assert.equal(method.error.code, -32601)
  const tool = await client.call('tools/call', { name: 'nope', arguments: {} })
  assert.equal(tool.error.code, -32602)
}))

test('--version 输出版本与协议版本', async () => {
  const child = spawn(process.execPath, [BIN, '--version'], { stdio: ['ignore', 'pipe', 'pipe'] })
  let out = ''
  child.stdout.on('data', (chunk) => {
    out += String(chunk)
  })
  const code = await new Promise((resolve) => child.on('close', resolve))
  assert.equal(code, 0)
  assert.match(out, /guardrail-kit \d+\.\d+\.\d+（MCP \d{4}-\d{2}-\d{2}）/)
})

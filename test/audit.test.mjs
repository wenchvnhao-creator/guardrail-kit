/**
 * 审计 sink：外部注入回调、异常不抛出、可恢复默认文件审计。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, existsSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { audit, setAuditSink } from '../src/audit.mjs'

test('注入 sink 后审计记录交给回调，不写本地文件', () => {
  const records = []
  setAuditSink((rec) => records.push(rec))
  try {
    const ok = audit({ tool: 'bash', action: 'deny', rule: 'G1' })
    assert.equal(ok, true)
    assert.equal(records.length, 1)
    assert.equal(records[0].tool, 'bash')
    assert.equal(records[0].action, 'deny')
    assert.match(records[0].ts, /^\d{4}-\d{2}-\d{2}T/)
  } finally {
    setAuditSink(null)
  }
})

test('sink 抛异常时 audit 返回 false 且不向上抛', () => {
  setAuditSink(() => {
    throw new Error('sink down')
  })
  try {
    assert.equal(audit({ tool: 'bash' }), false)
  } finally {
    setAuditSink(null)
  }
})

test('恢复默认后写入本地 JSONL（GUARDRAIL_HOME 指向临时目录）', () => {
  const home = mkdtempSync(join(tmpdir(), 'guardrail-audit-'))
  const old = process.env.GUARDRAIL_HOME
  process.env.GUARDRAIL_HOME = home
  try {
    assert.equal(audit({ tool: 'bash', action: 'allow' }), true)
    const dir = join(home, 'var', 'audit')
    assert.equal(existsSync(dir), true)
    const files = readdirSync(dir)
    assert.equal(files.length, 1)
    const first = JSON.parse(readFileSync(join(dir, files[0]), 'utf8').trim())
    assert.equal(first.tool, 'bash')
    assert.equal(first.action, 'allow')
  } finally {
    if (old === undefined) delete process.env.GUARDRAIL_HOME
    else process.env.GUARDRAIL_HOME = old
    rmSync(home, { recursive: true, force: true })
  }
})

import test from 'node:test'
import assert from 'node:assert/strict'

import { evaluate, reasonFor, summarize, RULES } from '../src/rules.mjs'

const OPS = {
  allowHosts: [],
  phase: 'normal',
  protectedPaths: ['业务数据', '历史归档'],
  protectedAllow: ['业务数据/收件箱'],
}

function verdictOf(exec, opts = OPS) {
  return evaluate(exec, opts).verdict
}

test('G1 生产库 DDL 被拒', () => {
  const v = verdictOf({ name: 'bash', arguments: { command: 'mysql -h db -e "drop table t"' } })
  assert.equal(v.id, 'G1')
  assert.match(reasonFor(v), /不可回滚/)
})

test('prepare 通道必须放行（否则连预案都提不出来）', () => {
  const v = verdictOf({ name: 'mcp__db__db_write_prepare', arguments: { sql: 'DROP TABLE t' } })
  assert.equal(v, null)
})

test('G2 无 WHERE 的 DML 被拒', () => {
  const v = verdictOf({ name: 'bash', arguments: { command: 'mysql -e "delete from t"' } })
  assert.equal(v.id, 'G2')
})

test('带 WHERE 的 DML 变成 ask（G7），不是 deny', () => {
  const v = verdictOf({ name: 'bash', arguments: { command: 'mysql -e "update t set x=1 where id=2"' } })
  assert.equal(v.id, 'G7')
  assert.equal(v.action, 'ask')
})

test('文档里出现 SQL 字样不误伤（没有真实执行信号）', () => {
  const v = verdictOf({ name: 'bash', arguments: { command: 'grep "delete from" docs/notes.md' } })
  assert.equal(v, null)
})

test('G3 读取凭据文件被拒', () => {
  const v = verdictOf({ name: 'read', arguments: { file_path: '/repo/.secrets/db.env' } })
  assert.equal(v.id, 'G3')
})

test('G4 出网被拒；白名单命中放行', () => {
  const exec = { name: 'bash', arguments: { command: 'curl http://internal-health/status' } }
  assert.equal(verdictOf(exec).id, 'G4')
  assert.equal(verdictOf(exec, { ...OPS, allowHosts: ['internal-health'] }), null)
})

test('G5 写受保护目录被拒，读同一路径放行，豁免路径放行', () => {
  const write = { name: 'write', arguments: { file_path: '业务数据/订单/a.csv' } }
  assert.equal(verdictOf(write).id, 'G5')
  const read = { name: 'read', arguments: { file_path: '业务数据/订单/a.csv' } }
  assert.equal(verdictOf(read), null)
  const allowed = { name: 'write', arguments: { file_path: '业务数据/收件箱/a.csv' } }
  assert.equal(verdictOf(allowed), null)
})

test('G8 冻结期 ssh 变更被拒，平时放行', () => {
  const exec = { name: 'bash', arguments: { command: 'ssh prod "systemctl restart app"' } }
  assert.equal(verdictOf(exec, { ...OPS, phase: 'freeze' }).id, 'G8')
  assert.equal(verdictOf(exec, { ...OPS, phase: 'normal' }), null)
})

test('G9 PII 路径被拒且证据已掩码', () => {
  const v = verdictOf({ name: 'read', arguments: { file_path: '名单/示例_110101201001011234_L3/a.md' } })
  assert.equal(v.id, 'G9')
  assert.doesNotMatch(String(v.evidence), /110101201001011234/)
  assert.match(String(v.evidence), /masked/)
})

test('G9 不误伤 git 哈希', () => {
  const v = verdictOf({ name: 'read', arguments: { file_path: 'repo/.git/objects/17923455942ab3f0011223344556677889900aa' } })
  assert.equal(v, null)
})

test('规则自身抛错 → fail-closed（按拒绝处理）', () => {
  const broken = [{ id: 'X1', action: 'deny', title: '坏规则', match() { throw new Error('boom') } }]
  const { verdict } = evaluate({ name: 'bash', arguments: { command: 'ls' } }, OPS, broken)
  assert.equal(verdict.action, 'deny')
  assert.match(reasonFor(verdict), /fail-closed/)
})

test('deny 优先于 ask（顺序即优先级）', () => {
  const { verdict } = evaluate(
    { name: 'bash', arguments: { command: 'mysql -e "drop table t"' } },
    OPS,
    [
      { id: 'A1', action: 'ask', title: '先 ask', match: () => ({ evidence: 'x' }), reason: () => 'ask' },
      { id: 'D1', action: 'deny', title: '后 deny', match: () => ({ evidence: 'y' }), reason: () => 'deny' },
    ],
  )
  assert.equal(verdict.id, 'D1')
})

test('summarize 给口令与路径 PII 打码', () => {
  const s = summarize({ name: 'bash', arguments: { command: 'mysql password=abc123 cat 名单/示例_110101201001011234_L3/a' } })
  assert.doesNotMatch(s, /abc123/)
  assert.doesNotMatch(s, /110101201001011234/)
  assert.match(s, /\*\*\*/)
})

test('规则表至少包含 8 条且 id 唯一', () => {
  assert.ok(RULES.length >= 8)
  assert.equal(new Set(RULES.map((r) => r.id)).size, RULES.length)
})

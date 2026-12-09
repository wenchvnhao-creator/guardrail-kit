import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const HERE = dirname(fileURLToPath(import.meta.url))
const CLI = join(HERE, '..', 'bin', 'guardrail.mjs')

function run(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' })
}

test('CLI rules 退出 0', () => {
  const r = run(['rules'])
  assert.equal(r.status, 0)
  assert.match(r.stdout, /G1/)
})

test('CLI check dry-run 默认放行但仍提示', () => {
  const r = run(['check', '--tool', 'bash', '--command', 'curl https://example.com'])
  assert.equal(r.status, 0)
  assert.match(r.stderr, /dry-run/)
})

test('CLI check --enforce 拦截', () => {
  const r = run(['check', '--tool', 'bash', '--command', 'curl https://example.com', '--enforce'])
  assert.equal(r.status, 1)
  assert.match(r.stderr, /G4/)
})

test('CLI fixtures 全过', () => {
  const r = run(['fixtures'])
  assert.equal(r.status, 0, r.stdout)
})

test('CLI eval 全过', () => {
  const r = run(['eval'])
  assert.equal(r.status, 0, r.stdout)
  assert.match(r.stdout, /21\/21/)
})

test('CLI 用法错误退出 2', () => {
  assert.equal(run(['nope']).status, 2)
})

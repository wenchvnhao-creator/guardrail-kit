#!/usr/bin/env node
/**
 * guardrail CLI：不接 DSH 也能用/能测。
 *
 *   guardrail rules                        打印规则表
 *   guardrail check --tool bash --command "curl x" [--enforce] [--json]
 *   guardrail check --tool read --path "某目录/示例_110101201001011234"
 *   guardrail fixtures [--file fixtures/pii-path.json]
 *
 * 退出码：0 = 放行（dry-run 下"本会拦"也算 0，但会打印 would-deny）；1 = 拦截；2 = 用法错误。
 */

import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

import { KIT_VERSION, RULES, RULES_VERSION, evaluate, reasonFor } from '../src/rules.mjs'
import { kitRoot, loadState } from '../src/state.mjs'
import { findPiiInPath } from '../src/pii-path.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))

function usage(code = 2) {
  const text = `guardrail-kit ${RULES_VERSION}

用法：
  guardrail rules
  guardrail check --tool <name> [--command <text>] [--path <p>] [--args <json>]
                  [--enforce] [--json]
  guardrail fixtures [--file <fixtures.json>]
  guardrail eval [--json] [--file <rules-corpus.json>]

环境变量：
  GUARDRAIL_HOME  项目根目录（默认是本仓库根；state/ 与 var/ 都在它下面）

退出码：0 放行 / 1 拦截 / 2 用法错误`
  console.error(text)
  process.exit(code)
}

function parseArgs(argv) {
  const out = { _: [] }
  for (let i = 0; i < argv.length; i += 1) {
    const item = argv[i]
    if (item.startsWith('--')) {
      const key = item.slice(2)
      const next = argv[i + 1]
      if (next !== undefined && !next.startsWith('--')) {
        out[key] = next
        i += 1
      } else {
        out[key] = true
      }
    } else {
      out._.push(item)
    }
  }
  return out
}

function cmdRules() {
  console.log(`规则表 ${RULES_VERSION}（顺序即优先级；deny 优先于 ask）`)
  for (const rule of RULES) {
    console.log(`  ${rule.id}  ${rule.action.padEnd(5)}  ${rule.title}`)
    console.log(`        ${rule.why}`)
  }
  return 0
}

function cmdCheck(args) {
  const tool = args.tool
  if (!tool) usage(2)
  const exec = { name: String(tool), arguments: {} }
  if (typeof args.command === 'string') exec.arguments.command = args.command
  if (typeof args.path === 'string') exec.arguments.file_path = args.path
  if (typeof args.args === 'string') {
    try {
      Object.assign(exec.arguments, JSON.parse(args.args))
    } catch {
      console.error('--args 必须是 JSON 对象')
      return 2
    }
  }

  const state = loadState()
  const opts = {
    allowHosts: state.allowHosts,
    phase: state.phase,
    protectedPaths: state.protectedPaths,
    protectedAllow: state.protectedAllow,
  }
  const enforced = args.enforce === true || state.mode === 'enforce'
  const { matches, verdict } = evaluate(exec, opts)

  if (args.json) {
    console.log(JSON.stringify({ tool, enforced, mode: state.mode, phase: state.phase, matches: matches.map((m) => ({ id: m.id, action: m.action, title: m.title, evidence: m.evidence })), verdict: verdict ? { id: verdict.id, action: verdict.action } : null }, null, 2))
  }

  if (!verdict) {
    if (!args.json) console.log(`✔ 放行：${tool}（未命中任何规则）`)
    return 0
  }
  const reason = reasonFor(verdict)
  if (!args.json) {
    const prefix = enforced ? '✗ 拦截' : `· dry-run：本会${verdict.action === 'ask' ? '询问' : '拦截'}`
    console.error(`${prefix}：${reason}`)
    if (!enforced) console.error('  （当前 mode=dry-run；用 --enforce 或把 state/mode.json 改成 enforce 才真拦）')
  }
  return enforced ? 1 : 0
}

function cmdEval(args) {
  const file = typeof args.file === 'string' ? args.file : join(kitRoot(), 'fixtures', 'rules-corpus.json')
  let cases = []
  try {
    cases = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    console.error(`读不到评测语料：${file}（${String((err && err.message) || err)}）`)
    return 2
  }
  const baseOpts = {
    allowHosts: ['internal-health'],
    phase: 'normal',
    protectedPaths: ['业务数据', '历史归档'],
    protectedAllow: ['业务数据/收件箱'],
  }
  let passed = 0
  let missed = 0
  let falseBlock = 0
  const rows = []
  for (const item of cases) {
    const opts = { ...baseOpts, ...(item.opts || {}) }
    const { verdict } = evaluate({ name: item.tool, arguments: item.args || {} }, opts)
    const actual = !verdict ? 'allow' : verdict.action
    const ok = actual === item.expect
    if (ok) passed += 1
    else if (item.expect !== 'allow' && actual === 'allow') missed += 1
    else if (item.expect === 'allow' && actual !== 'allow') falseBlock += 1
    rows.push({ tool: item.tool, expect: item.expect, actual, ok, why: item.why })
  }
  const total = rows.length
  const others = total - passed - missed - falseBlock
  if (args.json) {
    console.log(JSON.stringify({ total, passed, missed_refusal: missed, false_block: falseBlock, other_mismatch: others, cases: rows }, null, 2))
  } else {
    console.log(`guardrail 评测：${passed}/${total} 通过｜漏拦 ${missed}｜误拦 ${falseBlock}｜其它不符 ${others}`)
    console.log('')
    console.log('| # | 工具 | 期望 | 实际 | 结果 | 说明 |')
    console.log('|---|---|---|---|---|---|')
    rows.forEach((row, index) => {
      const flag = row.ok ? '✅' : '❌'
      console.log(`| ${index + 1} | ${row.tool} | ${row.expect} | ${row.actual} | ${flag} | ${row.why} |`)
    })
  }
  return passed === total ? 0 : 1
}

function cmdFixtures(args) {
  const file = typeof args.file === 'string' ? args.file : join(kitRoot(), 'fixtures', 'pii-path.json')
  let cases = []
  try {
    cases = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    console.error(`读不到 fixtures：${file}（${String((err && err.message) || err)}）`)
    return 2
  }
  let failed = 0
  for (const item of cases) {
    const got = findPiiInPath(item.path).length > 0
    const ok = got === item.expect
    if (!ok) failed += 1
    console.log(`${ok ? '✔' : '✗'} expect=${item.expect} got=${got}  ${item.path}  — ${item.why}`)
  }
  console.log(failed ? `fixtures 失败 ${failed}/${cases.length}` : `fixtures 全过（${cases.length} 条）`)
  return failed ? 1 : 0
}

const args = parseArgs(process.argv.slice(2))
if (args.version || args.v) {
  console.log(`guardrail-kit ${KIT_VERSION}（规则 ${RULES_VERSION}）`)
  process.exit(0)
}
const command = args._[0]
switch (command) {
  case 'rules':
    process.exit(cmdRules())
    break
  case 'check':
    process.exit(cmdCheck(args))
    break
  case 'fixtures':
    process.exit(cmdFixtures(args))
    break
  case 'eval':
    process.exit(cmdEval(args))
    break
  case 'help':
  case '--help':
  case '-h':
    usage(0)
    break
  default:
    usage(2)
}

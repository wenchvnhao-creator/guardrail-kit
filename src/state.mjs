/**
 * 运行状态：拦不拦（mode）、什么阶段（phase）、白名单与受保护目录。
 *
 * 设计取舍：
 *   · mode 缺失 → **dry-run**（缺省不拦，便于第一次接入时校准误伤）；
 *   · mode 存在但解析失败/值非法 → **enforce + 记错误**（"状态判不准"不能等于"门禁失效"）；
 *   · 白名单读不到 → 空名单（出网全拦，安全方向正确）。
 *
 * 所有名单都在 state/ 下，规则代码里不写死任何具体目录。
 */

import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const HERE = dirname(fileURLToPath(import.meta.url))

/** 项目根目录；可用 GUARDRAIL_HOME 覆盖（测试与非常规布局）。 */
export function kitRoot() {
  return process.env.GUARDRAIL_HOME || dirname(HERE)
}
export function stateDir() {
  return join(kitRoot(), 'state')
}
export function auditDir() {
  return join(kitRoot(), 'var', 'audit')
}

function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'))
}

/**
 * @returns {{ok:boolean, mode:'dry-run'|'enforce', phase:'normal'|'freeze',
 *            allowHosts:string[], protectedPaths:string[], protectedAllow:string[], error?:string}}
 */
export function loadState() {
  const out = {
    ok: true,
    mode: 'dry-run',
    phase: 'normal',
    allowHosts: [],
    protectedPaths: [],
    protectedAllow: [],
    error: undefined,
  }
  const dir = stateDir()
  if (!existsSync(dir)) {
    return { ...out, ok: false, error: `找不到 state 目录：${dir}` }
  }

  const modeFile = join(dir, 'mode.json')
  if (existsSync(modeFile)) {
    try {
      const raw = readJson(modeFile)
      if (raw && (raw.mode === 'dry-run' || raw.mode === 'enforce')) out.mode = raw.mode
      else out.error = `mode.json 的 mode 非法（按 enforce 继续）`
      if (raw && (raw.phase === 'normal' || raw.phase === 'freeze')) out.phase = raw.phase
      else out.phase = 'normal'
      if (out.error) out.mode = 'enforce'
    } catch (err) {
      out.mode = 'enforce'
      out.error = `mode.json 解析失败（按 enforce 继续）：${String((err && err.message) || err)}`
    }
  } else {
    out.error = `mode.json 不存在（按 dry-run 继续）：${modeFile}`
  }

  const hostsFile = join(dir, 'allow-hosts.txt')
  if (existsSync(hostsFile)) {
    try {
      out.allowHosts = readFileSync(hostsFile, 'utf8')
        .split(/\r?\n/)
        .map((line) => line.replace(/#.*$/, '').trim())
        .filter(Boolean)
    } catch {
      /* 白名单读不到 = 空名单：出网全拦 */
    }
  }

  const protectedFile = join(dir, 'protected-paths.json')
  if (existsSync(protectedFile)) {
    try {
      const raw = readJson(protectedFile)
      if (Array.isArray(raw && raw.protect)) out.protectedPaths = raw.protect.filter((x) => typeof x === 'string' && x)
      if (Array.isArray(raw && raw.allow)) out.protectedAllow = raw.allow.filter((x) => typeof x === 'string' && x)
    } catch (err) {
      out.protectedPaths = []
      out.error = [out.error, `protected-paths.json 解析失败（保护名单按空处理）：${String((err && err.message) || err)}`]
        .filter(Boolean)
        .join('；')
    }
  }

  return out
}

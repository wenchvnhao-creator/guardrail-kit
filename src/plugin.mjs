/**
 * DSH Host 插件适配层（可选）。
 *
 * 三个扩展点，不碰 agent 循环：
 *   ① ctx.tools.guard(fn)        —— 单调终局硬拒（deny）
 *   ② ctx.on('tools/pre-execute') —— 可询问水位（ask；审批策略为 never 时自动退化为拒绝）
 *   ③ ctx.on('tools/result')      —— 只读观测：把"拦停后模型收到了什么"也留痕
 *
 * 状态目录不可用时**主动 abstain**（一个工具都不拦，也不抛异常），
 * 避免"门禁装不上"把整个 preset 组合拖垮。
 *
 * 本文件零第三方 import：只有 node: 内建与同目录相对模块。
 */

import { evaluate, reasonFor, summarize, RULES_VERSION } from './rules.mjs'
import { loadState } from './state.mjs'
import { audit, sessionIdOf } from './audit.mjs'

export const name = 'guardrail-kit'
export const inject = ['tools']

const LOGGED = new WeakSet()

function logOnce(exec, rec) {
  try {
    if (exec && typeof exec === 'object') {
      if (LOGGED.has(exec)) return
      LOGGED.add(exec)
    }
  } catch {
    /* WeakSet 失败不影响判定 */
  }
  audit(rec)
}

export function apply(ctx) {
  const initial = loadState()
  if (!initial.ok) {
    audit({ level: 'fatal', plugin: name, rulesVersion: RULES_VERSION, event: 'abstain', reason: initial.error })
    return
  }

  audit({
    level: 'info',
    plugin: name,
    rulesVersion: RULES_VERSION,
    event: 'mounted',
    mode: initial.mode,
    phase: initial.phase,
    allowHosts: initial.allowHosts.length,
    protectedPaths: initial.protectedPaths.length,
    note: initial.error,
  })

  const TTL_MS = Number(process.env.GUARDRAIL_TTL_MS ?? 3000)
  let cached = initial
  let cachedAt = Date.now()

  function current() {
    const now = Date.now()
    if (now - cachedAt >= TTL_MS) {
      const fresh = loadState()
      if (fresh.ok) {
        cached = fresh
        cachedAt = now
      } else {
        cachedAt = now
      }
    }
    return cached
  }

  const opts = () => ({
    allowHosts: current().allowHosts,
    phase: current().phase,
    protectedPaths: current().protectedPaths,
    protectedAllow: current().protectedAllow,
  })
  const enforcing = () => current().mode === 'enforce'

  ctx.tools.guard((exec) => {
    let verdict = null
    try {
      verdict = evaluate(exec, opts()).verdict
    } catch (err) {
      logOnce(exec, {
        level: 'error',
        plugin: name,
        event: 'rule-fault',
        tool: exec && exec.name,
        callId: exec && exec.callId,
        session: sessionIdOf(exec),
        error: String((err && err.message) || err),
        effective: 'deny',
        mode: current().mode,
      })
      return `已拦截（门禁规则故障，fail-closed）：${String((err && err.message) || err)}。`
    }
    if (!verdict || verdict.action !== 'deny') return undefined

    logOnce(exec, {
      level: 'guard',
      plugin: name,
      event: 'hit',
      rule: verdict.id,
      title: verdict.title,
      evidence: verdict.evidence,
      tool: exec && exec.name,
      callId: exec && exec.callId,
      session: sessionIdOf(exec),
      summary: summarize(exec),
      mode: current().mode,
      effective: enforcing() ? 'denied' : 'logged-only',
    })

    return enforcing() ? reasonFor(verdict) : undefined
  })

  ctx.on('tools/pre-execute', (exec, next) => {
    let verdict = null
    try {
      verdict = evaluate(exec, opts()).verdict
    } catch {
      return next()
    }
    if (!verdict || verdict.action !== 'ask') return next()

    logOnce(exec, {
      level: 'ask',
      plugin: name,
      event: 'hit',
      rule: verdict.id,
      title: verdict.title,
      evidence: verdict.evidence,
      tool: exec && exec.name,
      callId: exec && exec.callId,
      session: sessionIdOf(exec),
      summary: summarize(exec),
      mode: current().mode,
      effective: enforcing() ? 'asked' : 'logged-only',
    })

    if (!enforcing()) return next()
    return { kind: 'ask', reason: reasonFor(verdict) }
  })

  ctx.on('tools/result', (exec, result) => {
    try {
      if (!(result && result.isError)) return
      const msg = result.error && result.error.message
      if (typeof msg !== 'string' || !msg.includes('已拦截')) return
      audit({
        level: 'result',
        plugin: name,
        event: 'denied-observed',
        tool: exec && exec.name,
        callId: exec && exec.callId,
        session: sessionIdOf(exec),
        reason: msg.slice(0, 300),
        mode: current().mode,
      })
    } catch {
      /* 观测失败绝不影响执行 */
    }
  })
}

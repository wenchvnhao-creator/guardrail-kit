import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

import { findPiiInPath, maskPath } from '../src/pii-path.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const CASES = JSON.parse(readFileSync(join(HERE, '..', 'fixtures', 'pii-path.json'), 'utf8'))

for (const item of CASES) {
  test(`fixture: ${item.why}`, () => {
    assert.equal(findPiiInPath(item.path).length > 0, item.expect, item.path)
  })
}

test('掩码不保留完整证件号/手机号', () => {
  const masked = maskPath('名单/示例_110101201001011234_L3/联系/13800138000.docx')
  assert.doesNotMatch(masked, /110101201001011234/)
  assert.doesNotMatch(masked, /13800138000/)
  assert.match(masked, /masked/)
})

test('空路径不报错', () => {
  assert.deepEqual(findPiiInPath(''), [])
  assert.equal(maskPath(''), '')
})

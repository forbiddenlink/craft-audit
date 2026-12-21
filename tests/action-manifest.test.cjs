const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')

const manifest = fs.readFileSync(path.join(__dirname, '..', 'action.yml'), 'utf8')

function topLevel(key) {
  const match = manifest.match(new RegExp(`^${key}:\\s*(.+)$`, 'm'))
  return match ? match[1].trim().replace(/^['"]|['"]$/g, '') : undefined
}

test('action.yml description fits the GitHub Marketplace limit', () => {
  const description = topLevel('description')
  assert.ok(description, 'action.yml needs a top-level description')
  assert.ok(
    description.length < 125,
    `description is ${description.length} characters; the Marketplace requires fewer than 125`
  )
})

test('action.yml has the name and branding the Marketplace requires', () => {
  assert.ok(topLevel('name'), 'action.yml needs a top-level name')
  assert.match(manifest, /^branding:\n\s+icon:\s*\S+\n\s+color:\s*\S+/m)
})

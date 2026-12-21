import * as path from 'node:path'

import { SecurityIssue } from '../types'
import { safeReadFile } from '../utils/fs'

/**
 * Checks how a project exposes Craft to AI agents over MCP: Craft's own server
 * (5.12+, settings under the `mcp` key of project config) and the stimmt
 * craft-mcp plugin's dangerous tools.
 */

const CRAFT_MCP_DOCS = 'https://craftcms.com/docs/5.x/system/mcp.html'
const STIMMT_DOCS = 'https://github.com/stimmtdigital/craft-mcp/blob/main/docs/configuration.md'
const PROJECT_YAML = 'config/project/project.yaml'
const PLUGIN_CONFIG = 'config/craft-mcp.php'
const NON_PRODUCTION = /^(?:dev|devs?|development|local|test|testing|staging|stage)$/i

type YamlValue = string | string[]

/** Reads the scalar and list values directly under the top-level `mcp:` key. */
export function readMcpSettings(yaml: string): Record<string, YamlValue> | undefined {
  const lines = yaml.split('\n')
  const start = lines.findIndex((line) => /^mcp:\s*$/.test(line))
  if (start === -1) return undefined

  const settings: Record<string, YamlValue> = {}
  let listKey: string | undefined
  for (const line of lines.slice(start + 1)) {
    if (/^\S/.test(line)) break
    const item = /^\s{4,}-\s*(.+?)\s*$/.exec(line)
    if (item && listKey) {
      ;(settings[listKey] as string[]).push(unquote(item[1]))
      continue
    }
    const pair = /^\s{2}(\w+):\s*(.*?)\s*$/.exec(line)
    if (!pair) continue
    if (pair[2] === '' || pair[2] === '[]') {
      listKey = pair[1]
      settings[pair[1]] = []
    } else {
      listKey = undefined
      settings[pair[1]] = unquote(pair[2])
    }
  }
  return settings
}

function unquote(value: string): string {
  return value.replace(/^(['"])(.*)\1$/, '$2')
}

const isTrue = (value: YamlValue | undefined): boolean => value === 'true'
const listOf = (value: YamlValue | undefined): string[] => (Array.isArray(value) ? value : [])

function mcpIssue(
  ruleId: string,
  severity: SecurityIssue['severity'],
  file: string,
  message: string,
  suggestion: string,
  docsUrl: string,
  key: string
): SecurityIssue {
  return {
    severity,
    category: 'security',
    type: 'mcp-exposure',
    ruleId,
    file,
    message,
    suggestion,
    docsUrl,
    confidence: 0.9,
    fingerprint: `${ruleId}:${file}:${key}`,
  }
}

function checkCraftServer(settings: Record<string, YamlValue>): SecurityIssue[] {
  if (!isTrue(settings.publicEnabled)) return []
  const issues: SecurityIssue[] = []

  const states = ['publicAllowDrafts', 'publicAllowRevisions', 'publicAllowInactive'].filter(
    (key) => isTrue(settings[key])
  )
  if (states.length > 0) {
    issues.push(
      mcpIssue(
        'security/mcp-public-unpublished-content',
        'high',
        PROJECT_YAML,
        `Craft's public MCP server lets anyone without signing in query unpublished content (${states.join(', ')}).`,
        'Turn off Allow Drafts, Allow Revisions and Allow Inactive Elements under Settings → MCP → Public, or move the use case to the authenticated server.',
        `${CRAFT_MCP_DOCS}#public-server`,
        states.join(',')
      )
    )
  }

  const userGroups = listOf(settings.publicUserGroupHandles)
  if (userGroups.length > 0) {
    issues.push(
      mcpIssue(
        'security/mcp-public-user-data',
        'high',
        PROJECT_YAML,
        `Craft's public MCP server exposes users in ${userGroups.join(', ')} to anyone without signing in.`,
        'Remove the user groups from the public server content approvals unless every field on those users is meant to be public.',
        `${CRAFT_MCP_DOCS}#public-server`,
        userGroups.join(',')
      )
    )
  }

  const tools = listOf(settings.publicTools).filter((tool) => !tool.startsWith('craft_'))
  if (tools.length > 0) {
    issues.push(
      mcpIssue(
        'security/mcp-public-plugin-tools',
        'medium',
        PROJECT_YAML,
        `Craft's public MCP server offers plugin tools to anonymous callers: ${tools.join(', ')}. Plugins decide what their own public tools return.`,
        'Confirm each plugin tool restricts its output to public data, or remove it from the public server.',
        `${CRAFT_MCP_DOCS}#public-server`,
        tools.join(',')
      )
    )
  }
  return issues
}

interface ConfigBlock {
  key: string | undefined
  start: number
  end: number
}

/** Top-level `'env' => [ ... ]` blocks in a Craft multi-environment config file. */
function environmentBlocks(php: string): ConfigBlock[] {
  const body = php.indexOf('return')
  const open = php.indexOf('[', body === -1 ? 0 : body)
  if (open === -1) return []
  const blocks: ConfigBlock[] = []
  let depth = 0
  let current: ConfigBlock | undefined
  for (let i = open; i < php.length; i++) {
    const c = php[i]
    if (c === "'" || c === '"') {
      for (i++; i < php.length && php[i] !== c; i++) if (php[i] === '\\') i++
    } else if (c === '[') {
      depth++
      if (depth === 2) {
        const key = /['"]([^'"]+)['"]\s*=>\s*$/.exec(php.slice(Math.max(open, i - 80), i))?.[1]
        current = { key, start: i, end: i }
      }
    } else if (c === ']') {
      if (depth === 2 && current) {
        current.end = i
        blocks.push(current)
        current = undefined
      }
      depth--
      if (depth === 0) break
    }
  }
  return blocks
}

function checkPluginConfig(php: string): SecurityIssue[] {
  const setting = /['"]enableDangerousTools['"]\s*=>\s*(true|false)\b/g
  const blocks = environmentBlocks(php)
  const multiEnvironment = blocks.some((block) => block.key === '*')
  const exposed: string[] = []

  for (const match of php.matchAll(setting)) {
    if (match[1] !== 'true') continue
    const block = blocks.find((b) => match.index > b.start && match.index < b.end)
    // Without a '*' key the file applies as-is everywhere, production included.
    if (!multiEnvironment) exposed.push('every environment')
    else if (block?.key === '*') exposed.push("'*'")
    else if (block?.key && !NON_PRODUCTION.test(block.key)) exposed.push(`'${block.key}'`)
  }
  if (exposed.length === 0) return []

  return [
    mcpIssue(
      'security/mcp-dangerous-tools',
      'high',
      PLUGIN_CONFIG,
      `craft-mcp turns on its dangerous tools (PHP execution, raw SQL, GraphQL mutations, backups) for ${[...new Set(exposed)].join(', ')}, which includes production.`,
      "Set enableDangerousTools only inside a development environment block, such as 'dev' => ['enableDangerousTools' => true].",
      `${STIMMT_DOCS}#production`,
      [...new Set(exposed)].join(',')
    ),
  ]
}

export async function analyzeMcpExposure(projectPath: string): Promise<SecurityIssue[]> {
  const issues: SecurityIssue[] = []
  const yaml = await safeReadFile(path.join(projectPath, PROJECT_YAML))
  const settings = yaml ? readMcpSettings(yaml) : undefined
  if (settings) issues.push(...checkCraftServer(settings))

  const php = await safeReadFile(path.join(projectPath, PLUGIN_CONFIG))
  if (php) issues.push(...checkPluginConfig(php))
  return issues
}

import * as path from 'node:path'

import { SecurityIssue } from '../types'
import { safeReadFile, walkFiles } from '../utils/fs'

/**
 * Checks custom module and plugin PHP (everything outside vendor/) for the
 * controller and query mistakes that turn into Craft site vulnerabilities.
 */

const SKIP_DIRS = new Set([
  'vendor',
  'node_modules',
  '.git',
  'storage',
  'web',
  'public',
  'public_html',
  'cpresources',
])
const CONTROLLERS_DOCS = 'https://craftcms.com/docs/5.x/extend/controllers.html'
const QUERY_DOCS = 'https://www.yiiframework.com/doc/guide/2.0/en/db-query-builder#where'

const CONTROLLER_CLASS = /\bclass\s+\w+\s+extends\s+\\?(?:craft\\web\\)?Controller\b/
const ACTION = /\bpublic\s+function\s+action([A-Z]\w*)\s*\(/g
const ALLOW_ANONYMOUS = /\$(?:this->)?allowAnonymous\s*=\s*([^;]+);/
const CSRF_DISABLED = /\$(?:this->)?enableCsrfValidation\s*=\s*false\b/
const POST_ONLY = /->\s*requirePostRequest\s*\(|->\s*getIsPost\s*\(|->\s*isPost\b/
const WRITE_CALL =
  /->\s*(?:save|saveElement|delete|deleteElement|deleteElementById|saveUser|activateUser|insert|update|upsert|batchInsert|execute)\s*\(|\bcreateCommand\s*\(/
// A string condition built from a variable: where("id = $id"), where('id = ' . $id), createCommand("... {$x}").
const SQL_INTERPOLATION =
  /(?:\bcreateCommand|\b(?:where|andWhere|orWhere|having|andHaving|orHaving|orderBy|addOrderBy))\s*\(\s*(?:"[^"\n]*\$\w|'[^'\n]*'\s*\.\s*\$\w|\$\w+\s*\.\s*['"])/
const REQUEST_PARAM_REDIRECT =
  /->\s*redirect\s*\(\s*(?:\$this->request|\$request|Craft::\$app->(?:request|getRequest\(\)))\s*->\s*(?:getParam|getQueryParam|getBodyParam|getRequiredParam|getRequiredBodyParam|getRequiredQueryParam)\s*\(/

interface ActionBody {
  name: string
  id: string
  line: number
  body: string
}

function toPosix(p: string): string {
  return p.split(path.sep).join('/')
}

function lineAt(content: string, offset: number): number {
  let line = 1
  for (let i = 0; i < offset; i++) if (content.charCodeAt(i) === 10) line++
  return line
}

/** Offset just past the brace that closes the one at `open`, skipping strings and comments. */
function closingBrace(content: string, open: number): number {
  let depth = 0
  for (let i = open; i < content.length; i++) {
    const c = content[i]
    if (c === "'" || c === '"') {
      for (i++; i < content.length && content[i] !== c; i++) if (content[i] === '\\') i++
    } else if (c === '/' && content[i + 1] === '/') {
      while (i < content.length && content[i] !== '\n') i++
    } else if (c === '#' && content[i + 1] !== '[') {
      while (i < content.length && content[i] !== '\n') i++
    } else if (c === '/' && content[i + 1] === '*') {
      const end = content.indexOf('*/', i + 2)
      i = end === -1 ? content.length : end + 1
    } else if (c === '{') {
      depth++
    } else if (c === '}' && --depth === 0) {
      return i + 1
    }
  }
  return content.length
}

/** actionSaveGuestEntry -> save-guest-entry, as Craft routes it. */
function actionId(name: string): string {
  return name.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase()
}

function actions(content: string): ActionBody[] {
  const found: ActionBody[] = []
  for (const match of content.matchAll(ACTION)) {
    const open = content.indexOf('{', match.index)
    if (open === -1) continue
    found.push({
      name: `action${match[1]}`,
      id: actionId(match[1]),
      line: lineAt(content, match.index),
      body: content.slice(open, closingBrace(content, open)),
    })
  }
  return found
}

/** Action IDs reachable without logging in while the site is live, or 'all'. */
function anonymousActions(content: string): Set<string> | 'all' {
  const value = ALLOW_ANONYMOUS.exec(content)?.[1].trim()
  if (!value) return new Set()
  const live = (v: string): boolean => /\btrue\b|ALLOW_ANONYMOUS_LIVE|^\s*[13]\s*$/.test(v)
  if (!value.startsWith('[') && !/^array\s*\(/i.test(value)) return live(value) ? 'all' : new Set()

  const ids = new Set<string>()
  for (const item of value.replace(/^\[|\]$|^array\s*\(|\)$/gi, '').split(',')) {
    const [key, mapped] = item.split('=>')
    const id = /['"]([^'"]+)['"]/.exec(key)?.[1]
    if (!id) continue
    // A bare 'action-id' means ALLOW_ANONYMOUS_LIVE.
    if (mapped === undefined || live(mapped)) {
      if (id === '*') return 'all'
      ids.add(id)
    }
  }
  return ids
}

function issue(
  ruleId: string,
  type: SecurityIssue['type'],
  severity: SecurityIssue['severity'],
  file: string,
  line: number,
  code: string,
  message: string,
  suggestion: string,
  docsUrl: string,
  confidence: number
): SecurityIssue {
  return {
    severity,
    category: 'security',
    type,
    ruleId,
    file,
    line,
    code: code.trim(),
    message,
    suggestion,
    docsUrl,
    confidence,
    evidence: { snippet: code.trim() },
    fingerprint: `${ruleId}:${file}:${line}`,
  }
}

function checkController(content: string, file: string, lines: string[]): SecurityIssue[] {
  const issues: SecurityIssue[] = []
  const anonymous = anonymousActions(content)
  const isAnonymous = (id: string): boolean => anonymous === 'all' || anonymous.has(id)

  for (const action of actions(content)) {
    if (isAnonymous(action.id) && WRITE_CALL.test(action.body) && !POST_ONLY.test(action.body)) {
      issues.push(
        issue(
          'security/controller-anonymous-get-write',
          'controller-access',
          'high',
          file,
          action.line,
          lines[action.line - 1] ?? '',
          `${action.name} is open to anonymous visitors and writes data, but accepts GET requests. Craft checks CSRF tokens only on POST, so any page can make a visitor's browser call it.`,
          'Call $this->requirePostRequest() at the start of the action. If it must stay anonymous, also validate the input and rate-limit it.',
          CONTROLLERS_DOCS,
          0.8
        )
      )
    }
  }

  const csrf = CSRF_DISABLED.exec(content)
  if (csrf) {
    const line = lineAt(content, csrf.index)
    issues.push(
      issue(
        'security/controller-csrf-disabled',
        'csrf-disabled',
        anonymous === 'all' || (anonymous instanceof Set && anonymous.size > 0) ? 'high' : 'medium',
        file,
        line,
        lines[line - 1] ?? '',
        'Controller turns off CSRF validation for its actions.',
        "Keep CSRF validation on. For a webhook endpoint, disable it only for that action in beforeAction() and verify the sender's signature instead.",
        CONTROLLERS_DOCS,
        0.7
      )
    )
  }
  return issues
}

function checkLines(file: string, lines: string[]): SecurityIssue[] {
  const issues: SecurityIssue[] = []
  lines.forEach((text, index) => {
    if (SQL_INTERPOLATION.test(text)) {
      issues.push(
        issue(
          'security/php-sql-injection',
          'sql-injection',
          'high',
          file,
          index + 1,
          text,
          'SQL condition is built by putting a variable into the query string.',
          "Pass values as parameters: where(['id' => $id]) or where('id = :id', [':id' => $id]).",
          QUERY_DOCS,
          0.75
        )
      )
    }
    if (REQUEST_PARAM_REDIRECT.test(text)) {
      issues.push(
        issue(
          'security/controller-open-redirect',
          'controller-access',
          'medium',
          file,
          index + 1,
          text,
          'Controller redirects to a URL taken straight from the request (open redirect).',
          "Use $this->redirectToPostedUrl() with a hashed redirectInput(), or $this->request->getValidatedBodyParam('redirect').",
          CONTROLLERS_DOCS,
          0.8
        )
      )
    }
  })
  return issues
}

export async function analyzeModuleSecurity(
  projectPath: string,
  fileLimit?: number
): Promise<SecurityIssue[]> {
  const { files } = await walkFiles(projectPath, { maxFiles: fileLimit, skipDirs: SKIP_DIRS })
  const issues: SecurityIssue[] = []

  for (const filePath of files) {
    if (!filePath.endsWith('.php')) continue
    const content = await safeReadFile(filePath)
    if (!content) continue
    const file = toPosix(path.relative(projectPath, filePath))
    const lines = content.split('\n')
    if (CONTROLLER_CLASS.test(content)) issues.push(...checkController(content, file, lines))
    issues.push(...checkLines(file, lines))
  }
  return issues
}

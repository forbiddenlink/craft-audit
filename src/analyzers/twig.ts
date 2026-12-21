import * as fs from 'node:fs';
import * as path from 'node:path';

import { TemplateIssue } from '../types';
import { AnalysisCache } from '../core/cache.js';
import { logger } from '../core/logger.js';
import { TEMPLATE_PATTERNS, isTemplatePattern } from '../core/template-patterns.js';
import { analyzeTemplate, crossFileRelationIssues, type RawTemplateIssue, type TemplateFacts } from './twig-rules';

function normalizePattern(pattern?: string): TemplateIssue['pattern'] {
  if (pattern && isTemplatePattern(pattern)) return pattern;
  if (pattern) {
    logger.warn(`Unknown template pattern "${pattern}" from template analyzer; mapping to "inefficient-query".`);
  }
  return 'inefficient-query';
}

function toTemplateIssue(issue: RawTemplateIssue): TemplateIssue {
  const pattern = normalizePattern(issue.pattern);
  const { ruleId, docsUrl, confidence } = TEMPLATE_PATTERNS[pattern];
  const fingerprint = `${ruleId}:${issue.file ?? ''}:${issue.line ?? 0}:${issue.message}`;

  return {
    severity: issue.severity,
    category: 'template',
    pattern,
    ruleId,
    file: issue.file,
    line: issue.line,
    message: issue.message,
    suggestion: issue.suggestion,
    code: issue.code,
    confidence,
    docsUrl,
    evidence: issue.code ? { snippet: issue.code } : undefined,
    fingerprint,
    fix: issue.fix,
  };
}

function findTemplateFiles(dir: string): string[] {
  const files: string[] = [];
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return files;
  }
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...findTemplateFiles(fullPath));
    } else if (entry.name.endsWith('.twig') || entry.name.endsWith('.html')) {
      files.push(fullPath);
    }
  }
  return files;
}

export async function analyzeTwigTemplates(
  templatesPath: string,
  _verbose = false,
  cache?: AnalysisCache
): Promise<TemplateIssue[]> {
  if (!fs.existsSync(templatesPath)) {
    throw new Error(`Templates path not found: ${templatesPath}`);
  }

  const issues: TemplateIssue[] = [];
  const factsByFile = new Map<string, TemplateFacts>();
  for (const filePath of findTemplateFiles(templatesPath)) {
    const content = fs.readFileSync(filePath, 'utf8');
    const relativePath = path.relative(templatesPath, filePath).split(path.sep).join('/');
    const cached = cache?.get(filePath, content);
    const cachedFacts = cached && (cache?.getFacts(filePath, content) as TemplateFacts | undefined);
    if (cached && cachedFacts) {
      issues.push(...(cached as TemplateIssue[]));
      factsByFile.set(relativePath, cachedFacts);
      continue;
    }

    let fileIssues: TemplateIssue[];
    try {
      const result = analyzeTemplate(content, relativePath);
      fileIssues = result.issues.map(toTemplateIssue);
      factsByFile.set(relativePath, result.facts);
      cache?.set(filePath, content, fileIssues, result.facts);
    } catch (error) {
      throw new Error(`Template analysis failed on ${relativePath}: ${(error as Error).message}`, { cause: error });
    }
    issues.push(...fileIssues);
  }

  // Depends on several files, so it is recomputed from the per-file facts on every run.
  issues.push(...crossFileRelationIssues(factsByFile).map(toTemplateIssue));

  return issues;
}

/**
 * The advisory database shared by the Craft core, plugin and dependency CVE
 * checks. `craft-audit update-cves` writes it from the GitHub advisory
 * database and the CISA Known Exploited Vulnerabilities catalog.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

import type { AuditIssue, Severity } from '../types';
import { satisfiesRange } from './semver';
import { logger } from './logger.js';

export interface AdvisoryRange {
  /** GitHub advisory range, such as `>= 4.0.0-RC1, < 4.14.15`. */
  vulnerable: string;
  /** First patched release, or null when no fix has shipped. */
  fixedIn: string | null;
}

export interface Advisory {
  /** CVE id, or the GHSA id when the advisory has no CVE. */
  id: string;
  ghsa: string;
  package: string;
  title: string;
  severity: Exclude<Severity, 'info'>;
  ranges: AdvisoryRange[];
  url: string;
  /** On the CISA Known Exploited Vulnerabilities catalog. */
  kev?: true;
  /** FIRST EPSS probability (0-1) of exploitation in the next 30 days, as GitHub reports it. */
  epss?: number;
}

/** EPSS probability at which an advisory is treated as likely to be exploited. */
export const LIKELY_EXPLOITED_EPSS = 0.1;

export const ADVISORIES_PATH = path.resolve(__dirname, '../../data/advisories.json');

/**
 * Hand-maintained advisories for server software (nginx), kept apart from
 * advisories.json because `update-cves` rewrites that file from Packagist data.
 */
export const SERVER_ADVISORIES_PATH = path.resolve(__dirname, '../../data/server-advisories.json');

const cache = new Map<string, Advisory[]>();

function load(file: string): Advisory[] {
  const hit = cache.get(file);
  if (hit) return hit;
  let entries: Advisory[] = [];
  try {
    entries = JSON.parse(fs.readFileSync(file, 'utf-8')) as Advisory[];
  } catch {
    logger.debug(`Could not load ${path.relative(path.resolve(__dirname, '../..'), file)}`);
  }
  cache.set(file, entries);
  return entries;
}

export function loadAdvisories(): Advisory[] {
  return load(ADVISORIES_PATH);
}

export function loadServerAdvisories(): Advisory[] {
  return load(SERVER_ADVISORIES_PATH);
}

/** The range of `advisory` that `version` falls in, if any. */
export function matchingRange(advisory: Advisory, version: string): AdvisoryRange | undefined {
  return advisory.ranges.find((range) => satisfiesRange(version, range.vulnerable));
}

/** Advisories for `pkg` that affect `version`, with the range that matched. */
export function findAdvisories(
  advisories: readonly Advisory[],
  pkg: string,
  version: string,
): Array<{ advisory: Advisory; range: AdvisoryRange }> {
  const hits: Array<{ advisory: Advisory; range: AdvisoryRange }> = [];
  for (const advisory of advisories) {
    if (advisory.package !== pkg) continue;
    const range = matchingRange(advisory, version);
    if (range) hits.push({ advisory, range });
  }
  return hits;
}

/**
 * Actively exploited vulnerabilities rank as critical whatever their CVSS
 * score; ones EPSS rates as likely to be exploited rank at least high.
 */
export function effectiveSeverity(advisory: Advisory): Severity {
  if (advisory.kev) return 'critical';
  const likely = (advisory.epss ?? 0) >= LIKELY_EXPLOITED_EPSS;
  return likely && (advisory.severity === 'medium' || advisory.severity === 'low') ? 'high' : advisory.severity;
}

export function exploitNote(advisory: Advisory): string {
  if (advisory.kev) return ' CISA lists it as actively exploited.';
  if ((advisory.epss ?? 0) >= LIKELY_EXPLOITED_EPSS) {
    return ` EPSS rates a ${Math.round(advisory.epss! * 100)}% chance of exploitation in the next 30 days.`;
  }
  return '';
}

export function fixSuggestion(pkg: string, advisory: Advisory, range: AdvisoryRange): string {
  return range.fixedIn
    ? `Update ${pkg} to ${range.fixedIn} or later to resolve ${advisory.id}.`
    : `No patched release of ${pkg} exists for ${advisory.id} yet; apply the workaround in the advisory or remove the package.`;
}

const ADVISORY_RULES = new Set(['security/known-cve', 'security/plugin-cve', 'security/dependency-cve']);

/** `package\0id` for an advisory finding, read back from its fingerprint. */
function advisoryKey(issue: AuditIssue): string | undefined {
  if (!issue.ruleId || !ADVISORY_RULES.has(issue.ruleId) || !issue.fingerprint) return undefined;
  const parts = issue.fingerprint.split(':');
  // known-cve: rule:id:version; plugin/dependency: rule:id:package:version
  const pkg = issue.ruleId === 'security/known-cve' ? 'craftcms/cms' : parts[2];
  return pkg ? `${pkg}\u0000${parts[1]}` : undefined;
}

/** `package\0CVE` for a composer audit advisory finding (`pkg: title (CVE-…)`). */
function composerAuditKey(issue: AuditIssue): string | undefined {
  if (issue.ruleId !== 'system/composer-audit-advisory') return undefined;
  const pkg = /^([^\s:]+\/[^\s:]+):/.exec(issue.message)?.[1];
  const cve = /\((CVE-\d{4}-\d+)\)$/.exec(issue.message)?.[1];
  return pkg && cve ? `${pkg}\u0000${cve}` : undefined;
}

/**
 * When `composer audit` and the bundled advisory data report the same CVE for
 * the same package, keep the bundled finding: it carries the Craft-specific
 * rule id, the fixed version and the CISA exploited flag.
 */
export function dropComposerAuditDuplicates<T extends AuditIssue>(issues: T[]): T[] {
  const covered = new Set<string>();
  for (const issue of issues) {
    const key = advisoryKey(issue);
    if (key) covered.add(key);
  }
  if (covered.size === 0) return issues;
  return issues.filter((issue) => {
    const key = composerAuditKey(issue);
    return !key || !covered.has(key);
  });
}

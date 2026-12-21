/**
 * Shared suppression tag mapping for craft-audit-disable comments.
 *
 * The template analyzer recognises short pattern names (e.g. "n+1",
 * "missing-limit") inside `{# craft-audit-disable-next-line … #}` comments.
 * The mapping is derived from TEMPLATE_PATTERNS in ./template-patterns.
 */

import { TEMPLATE_PATTERNS } from './template-patterns';

/**
 * Maps a canonical rule ID (e.g. "template/n-plus-one-loop") to
 * the short suppression tag recognised by the template analyzer (e.g. "n+1").
 */
export const RULE_ID_TO_SUPPRESSION_TAG: Record<string, string> = Object.fromEntries(
  Object.entries(TEMPLATE_PATTERNS).map(([pattern, { ruleId }]) => [ruleId, pattern]),
);

/**
 * Resolve the suppression tag for a given rule ID.
 * Falls back to the raw ruleId when no short mapping exists.
 */
export function getSuppressionTag(ruleId: string): string {
  return RULE_ID_TO_SUPPRESSION_TAG[ruleId] ?? ruleId;
}

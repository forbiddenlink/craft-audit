/**
 * Single source of truth for template analyzer patterns.
 *
 * The Twig rules report short pattern names (e.g. "n+1"). Each pattern maps to
 * the canonical rule ID used everywhere else, a docs URL and a confidence score.
 * The short name is also the tag accepted in `{# craft-audit-disable-next-line … #}`.
 */
export const TEMPLATE_PATTERNS = {
  'n+1': {
    ruleId: 'template/n-plus-one-loop',
    docsUrl: 'https://craftcms.com/docs/5.x/development/performance',
    confidence: 0.82,
  },
  'missing-eager-load': {
    ruleId: 'template/missing-eager-load',
    docsUrl: 'https://craftcms.com/docs/5.x/development/element-queries',
    confidence: 0.78,
  },
  deprecated: {
    ruleId: 'template/deprecated-api',
    docsUrl: 'https://craftcms.com/docs/5.x/upgrade',
    confidence: 0.95,
  },
  'inefficient-query': {
    ruleId: 'template/inefficient-query',
    docsUrl: 'https://craftcms.com/docs/5.x/development/element-queries',
    confidence: 0.65,
  },
  'missing-limit': {
    ruleId: 'template/missing-limit',
    docsUrl: 'https://craftcms.com/docs/5.x/development/element-queries',
    confidence: 0.74,
  },
  'mixed-loading-strategy': {
    ruleId: 'template/mixed-loading-strategy',
    docsUrl: 'https://craftcms.com/docs/5.x/development/eager-loading.html',
    confidence: 0.9,
  },
  'xss-raw-output': {
    ruleId: 'security/xss-raw-output',
    docsUrl: 'https://craftcms.com/docs/5.x/development/twig#escaping',
    confidence: 0.88,
  },
  'ssti-dynamic-include': {
    ruleId: 'security/ssti-dynamic-include',
    docsUrl:
      'https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection',
    confidence: 0.92,
  },
  'twig-callable-injection': {
    ruleId: 'security/twig-callable-injection',
    docsUrl:
      'https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection',
    confidence: 0.9,
  },
  'open-redirect': {
    ruleId: 'security/open-redirect',
    docsUrl: 'https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html',
    confidence: 0.85,
  },
  'raw-sql-in-template': {
    ruleId: 'security/raw-sql-in-template',
    docsUrl: 'https://craftcms.com/docs/5.x/development/element-queries',
    confidence: 0.8,
  },
  'any-status-query': {
    ruleId: 'template/any-status-query',
    docsUrl: 'https://docs.craftcms.com/api/v5/craft-elements-db-entryquery.html#method-status',
    confidence: 0.75,
  },
  'dump-call': { ruleId: 'template/dump-call', docsUrl: 'https://craftcms.com/docs/5.x/development/twig#debugging', confidence: 0.98 },
  'include-tag': {
    ruleId: 'template/include-tag',
    docsUrl: 'https://twig.symfony.com/doc/3.x/functions/include.html',
    confidence: 0.95,
  },
  'form-missing-csrf': {
    ruleId: 'template/form-missing-csrf',
    docsUrl: 'https://craftcms.com/docs/5.x/development/forms#csrf',
    confidence: 0.9,
  },
  'img-missing-alt': { ruleId: 'template/img-missing-alt', docsUrl: 'https://www.w3.org/WAI/tutorials/images/', confidence: 0.85 },
  'input-missing-label': {
    ruleId: 'template/input-missing-label',
    docsUrl: 'https://www.w3.org/WAI/tutorials/forms/labels/',
    confidence: 0.7,
  },
  'empty-link': { ruleId: 'template/empty-link', docsUrl: 'https://www.w3.org/WAI/WCAG21/Techniques/html/H30', confidence: 0.8 },
  'cache-user-specific': {
    ruleId: 'security/cache-user-specific',
    docsUrl: 'https://craftcms.com/docs/5.x/reference/twig/tags.html#cache',
    confidence: 0.85,
  },
  'missing-lang': { ruleId: 'template/missing-lang', docsUrl: 'https://www.w3.org/WAI/WCAG21/Techniques/html/H57', confidence: 0.9 },
} as const

export type TemplatePattern = keyof typeof TEMPLATE_PATTERNS

export function isTemplatePattern(pattern: string): pattern is TemplatePattern {
  return Object.hasOwn(TEMPLATE_PATTERNS, pattern)
}

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { __testUtils } = require('../dist/analyzers/system');
const {
  parseMajorVersion,
  pluginHandleFromPackage,
  findPlugins,
  buildCraftInfo,
  buildIssues,
  tryReadJson,
  detectProjectPhpVersion,
} = __testUtils;

// ── parseMajorVersion ───────────────────────────────────────────────────

test('parseMajorVersion extracts major from semver', () => {
  assert.equal(parseMajorVersion('5.2.1'), 5);
  assert.equal(parseMajorVersion('4.0.0'), 4);
  assert.equal(parseMajorVersion('3.7.42'), 3);
});

test('parseMajorVersion handles constraint prefixes', () => {
  assert.equal(parseMajorVersion('^5.0'), 5);
  assert.equal(parseMajorVersion('~4.3'), 4);
  assert.equal(parseMajorVersion('>=8.1'), 8);
});

test('parseMajorVersion returns undefined for empty/missing input', () => {
  assert.equal(parseMajorVersion(undefined), undefined);
  assert.equal(parseMajorVersion(''), undefined);
});

test('parseMajorVersion returns undefined for non-version strings', () => {
  assert.equal(parseMajorVersion('unknown'), undefined);
  assert.equal(parseMajorVersion('latest'), undefined);
});

test('parseMajorVersion handles major-only version', () => {
  assert.equal(parseMajorVersion('8'), 8);
});

// ── pluginHandleFromPackage ─────────────────────────────────────────────

test('pluginHandleFromPackage extracts handle from vendor/name', () => {
  assert.equal(pluginHandleFromPackage('craftcms/commerce'), 'commerce');
  assert.equal(pluginHandleFromPackage('verbb/field-manager'), 'field-manager');
});

test('pluginHandleFromPackage returns name when no vendor prefix', () => {
  assert.equal(pluginHandleFromPackage('solo-package'), 'solo-package');
});

test('pluginHandleFromPackage lowercases and sanitizes', () => {
  assert.equal(pluginHandleFromPackage('vendor/MyPlugin'), 'myplugin');
});

test('pluginHandleFromPackage handles special characters', () => {
  // Characters not matching [a-zA-Z0-9_-] are replaced with -
  assert.equal(pluginHandleFromPackage('vendor/my.plugin'), 'my-plugin');
});

// ── findPlugins ─────────────────────────────────────────────────────────

test('findPlugins extracts craft-plugin types from lock', () => {
  const composer = { require: { 'craftcms/cms': '^5.0', 'verbb/field-manager': '^3.0' } };
  const lock = {
    packages: [
      { name: 'craftcms/cms', version: '5.2.0', type: 'craft-cms' },
      { name: 'verbb/field-manager', version: '3.1.0', type: 'craft-plugin' },
      { name: 'vendor/helper', version: '1.0.0', type: 'library' },
    ],
  };

  const plugins = findPlugins(composer, lock);
  assert.equal(plugins.length, 1);
  assert.equal(plugins[0].name, 'verbb/field-manager');
  assert.equal(plugins[0].handle, 'field-manager');
  assert.equal(plugins[0].version, '3.1.0');
});

test('findPlugins falls back to composer.require when no lock', () => {
  const composer = {
    require: {
      'craftcms/cms': '^5.0',
      'php': '^8.2',
      'verbb/field-manager': '^3.0',
      'vendor/some-lib': '^1.0',
    },
  };

  const plugins = findPlugins(composer, undefined);
  // Should include verbb/field-manager and vendor/some-lib but not craftcms/cms or php
  assert.ok(plugins.some((p) => p.name === 'verbb/field-manager'));
  assert.ok(plugins.every((p) => p.name !== 'craftcms/cms'));
  assert.ok(plugins.every((p) => p.name !== 'php'));
});

test('findPlugins excludes known non-plugin packages', () => {
  const composer = {
    require: {
      'yiisoft/yii2': '^2.0',
      'vlucas/phpdotenv': '^5.0',
      'ext-json': '*',
    },
  };

  const plugins = findPlugins(composer, undefined);
  assert.equal(plugins.length, 0);
});

test('findPlugins returns empty array when no require', () => {
  const plugins = findPlugins({}, undefined);
  assert.equal(plugins.length, 0);
});

// ── buildCraftInfo ──────────────────────────────────────────────────────

test('buildCraftInfo returns CraftInfo when craftcms/cms is in require', () => {
  const composer = {
    require: { 'craftcms/cms': '^5.2.0', php: '^8.2' },
  };

  const info = buildCraftInfo(composer, '8.2.5');
  assert.ok(info);
  assert.equal(info.version, '^5.2.0');
  assert.equal(info.phpVersion, '8.2.5');
  assert.equal(info.edition, 'unknown');
});

test('buildCraftInfo returns undefined when craftcms/cms is missing', () => {
  const composer = { require: { 'some/other': '^1.0' } };
  assert.equal(buildCraftInfo(composer, '8.2.0'), undefined);
});

test('buildCraftInfo uses platform php from config when runtime php not available', () => {
  const composer = {
    require: { 'craftcms/cms': '^5.0' },
    config: { platform: { php: '8.1.0' } },
  };

  const info = buildCraftInfo(composer, undefined);
  assert.ok(info);
  assert.equal(info.phpVersion, '8.1.0');
});

test('buildCraftInfo falls back to require php when no platform config', () => {
  const composer = {
    require: { 'craftcms/cms': '^5.0', php: '^8.2' },
  };

  const info = buildCraftInfo(composer, undefined);
  assert.ok(info);
  assert.equal(info.phpVersion, '^8.2');
});

// ── buildIssues ─────────────────────────────────────────────────────────

test('buildIssues reports composer-missing when no composer object', () => {
  const issues = buildIssues('/fake/path', undefined, undefined);
  assert.equal(issues.length, 1);
  assert.equal(issues[0].ruleId, 'system/composer-missing');
});

test('buildIssues reports craft-not-detected when no craftInfo', () => {
  const composer = { require: { 'some/thing': '^1.0' } };
  const issues = buildIssues('/fake/path', composer, undefined);
  assert.equal(issues.length, 1);
  assert.equal(issues[0].ruleId, 'system/craft-not-detected');
});

test('buildIssues reports legacy version for Craft 3.x', () => {
  const composer = { require: { 'craftcms/cms': '^3.8' } };
  const craftInfo = { version: '^3.8', edition: 'unknown', phpVersion: '8.0', dbDriver: 'unknown' };
  const issues = buildIssues('/fake/path', composer, craftInfo);
  assert.ok(issues.some((i) => i.ruleId === 'system/craft-version-legacy'));
});

test('buildIssues reports upgrade candidate for Craft 4.x', () => {
  const composer = { require: { 'craftcms/cms': '^4.5' } };
  const craftInfo = { version: '^4.5', edition: 'unknown', phpVersion: '8.1', dbDriver: 'unknown' };
  // Before Craft 4 security support ended on 2026-04-30.
  const issues = buildIssues('/fake/path', composer, craftInfo, new Date('2025-06-01T00:00:00Z'));
  assert.ok(issues.some((i) => i.ruleId === 'system/craft-major-upgrade-candidate'));
});

test('buildIssues reports Craft 4.x as end of life after 2026-04-30', () => {
  const composer = { require: { 'craftcms/cms': '^4.5' } };
  const craftInfo = { version: '^4.5', edition: 'unknown', phpVersion: '8.2', dbDriver: 'unknown' };
  const issues = buildIssues('/fake/path', composer, craftInfo, new Date('2026-11-18T00:00:00Z'));
  const eol = issues.find((i) => i.ruleId === 'system/craft-eol');
  assert.ok(eol);
  assert.equal(eol.severity, 'high');
  assert.match(eol.message, /2026-04-30/);
  assert.ok(!issues.some((i) => i.ruleId === 'system/craft-major-upgrade-candidate'));
});

test('buildIssues names the Craft 3 end-of-life date', () => {
  const composer = { require: { 'craftcms/cms': '^3.8' } };
  const craftInfo = { version: '^3.8', edition: 'unknown', phpVersion: '8.0', dbDriver: 'unknown' };
  const legacy = buildIssues('/fake/path', composer, craftInfo).find((i) => i.ruleId === 'system/craft-version-legacy');
  assert.match(legacy.message, /Security support ended 2024-04-30/);
});

test('buildIssues flags an end-of-life config.platform.php', () => {
  const composer = { require: { 'craftcms/cms': '^5.2' }, config: { platform: { php: '8.1.27' } } };
  const craftInfo = { version: '^5.2', edition: 'unknown', phpVersion: '8.1.27', dbDriver: 'unknown' };
  const issues = buildIssues('/fake/path', composer, craftInfo, new Date('2026-11-18T00:00:00Z'));
  const eol = issues.find((i) => i.ruleId === 'system/php-platform-eol');
  assert.ok(eol);
  assert.equal(eol.severity, 'high');
  assert.match(eol.message, /PHP 8\.1.*2025-12-31/);
  assert.equal(eol.evidence.details, 'composer.json config.platform.php = 8.1.27');
});

test('buildIssues warns when config.platform.php support ends within a year', () => {
  const composer = { require: { 'craftcms/cms': '^5.2' }, config: { platform: { php: '8.2' } } };
  const craftInfo = { version: '^5.2', edition: 'unknown', phpVersion: '8.2', dbDriver: 'unknown' };
  const soon = buildIssues('/fake/path', composer, craftInfo, new Date('2026-11-18T00:00:00Z'));
  assert.equal(soon.find((i) => i.ruleId === 'system/php-platform-eol-soon').severity, 'medium');
  const later = buildIssues('/fake/path', composer, craftInfo, new Date('2025-06-01T00:00:00Z'));
  assert.ok(!later.some((i) => i.ruleId.startsWith('system/php-platform')));
});

test('buildIssues ignores a supported or unparseable config.platform.php', () => {
  const craftInfo = { version: '^5.2', edition: 'unknown', phpVersion: '8.3', dbDriver: 'unknown' };
  for (const php of ['8.4.1', 'not-a-version']) {
    const composer = { require: { 'craftcms/cms': '^5.2' }, config: { platform: { php } } };
    const issues = buildIssues('/fake/path', composer, craftInfo, new Date('2026-11-18T00:00:00Z'));
    assert.equal(issues.length, 0, php);
  }
});

test('buildIssues reports old PHP version', () => {
  const composer = { require: { 'craftcms/cms': '^5.0' } };
  const craftInfo = { version: '^5.0', edition: 'unknown', phpVersion: '7.4', dbDriver: 'unknown' };
  const issues = buildIssues('/fake/path', composer, craftInfo);
  assert.ok(issues.some((i) => i.ruleId === 'system/php-version-old'));
});

test('buildIssues returns no issues for modern Craft 5 with PHP 8', () => {
  const composer = { require: { 'craftcms/cms': '^5.2' } };
  const craftInfo = { version: '^5.2', edition: 'unknown', phpVersion: '8.2.5', dbDriver: 'unknown' };
  const issues = buildIssues('/fake/path', composer, craftInfo);
  assert.equal(issues.length, 0);
});

// ── tryReadJson ─────────────────────────────────────────────────────────

test('tryReadJson returns undefined for non-existent file', () => {
  assert.equal(tryReadJson('/non/existent/path.json'), undefined);
});

test('tryReadJson parses valid JSON file', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'craft-audit-test-'));
  const filePath = path.join(tmpDir, 'test.json');
  fs.writeFileSync(filePath, JSON.stringify({ key: 'value' }), 'utf8');

  const result = tryReadJson(filePath);
  assert.deepEqual(result, { key: 'value' });

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('tryReadJson returns undefined for malformed JSON', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'craft-audit-test-'));
  const filePath = path.join(tmpDir, 'bad.json');
  fs.writeFileSync(filePath, '{not valid json', 'utf8');

  assert.equal(tryReadJson(filePath), undefined);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('detectProjectPhpVersion reads the PHP version the project pins, never the local runtime', () => {
  const make = (files) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'craft-audit-phpver-'));
    for (const [rel, body] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), body, 'utf8');
    }
    return dir;
  };
  assert.equal(detectProjectPhpVersion(make({ '.ddev/config.yaml': 'name: site\nphp_version: "8.3"\n' })), '8.3');
  assert.equal(detectProjectPhpVersion(make({ '.php-version': '8.1.27\n' })), '8.1.27');
  assert.equal(
    detectProjectPhpVersion(make({ Dockerfile: 'FROM php:8.3-cli AS build\nFROM craftcms/nginx:8.2\n' })),
    '8.2'
  );
  assert.equal(
    detectProjectPhpVersion(make({ 'docker-compose.yml': 'services:\n  web:\n    image: "php:8.0-apache"\n  db:\n    image: mysql:8.0\n' })),
    '8.0'
  );
  assert.equal(detectProjectPhpVersion(make({ Dockerfile: 'FROM node:20\n', 'README.md': 'php 7.4' })), undefined);
});

test('buildIssues flags a pre-release Craft 6 and leaves stable Craft 5 alone', () => {
  const beta = { version: '6.0.0-beta.5', edition: 'unknown', phpVersion: '8.3', dbDriver: 'unknown' };
  const issues = buildIssues('/fake/path', { require: { 'craftcms/cms': '6.0.0-beta.5' } }, beta);
  const prerelease = issues.find((i) => i.ruleId === 'system/craft-prerelease');
  assert.ok(prerelease);
  assert.match(prerelease.suggestion, /Laravel/);

  const stable = { version: '5.12.7', edition: 'unknown', phpVersion: '8.3', dbDriver: 'unknown' };
  const stableIssues = buildIssues('/fake/path', { require: { 'craftcms/cms': '5.12.7' } }, stable);
  assert.ok(!stableIssues.some((i) => i.ruleId === 'system/craft-prerelease'));
});

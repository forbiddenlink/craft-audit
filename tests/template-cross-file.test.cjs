const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { analyzeTwigTemplates } = require('../dist/analyzers/twig');
const { AnalysisCache } = require('../dist/core/cache');

function makeTemplates(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'craft-audit-xfile-'));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content, 'utf8');
  }
  return dir;
}

const crossFile = (issues) =>
  issues.filter((i) => i.pattern === 'n+1' && / in _partials\//.test(i.message)).map((i) => `${i.file}:${i.line}:${i.message.split(':')[1].trim().split(' ')[0]}`);

const FILES = {
  'index.twig': [
    "{% for entry in craft.entries.section('blog').limit(10).all() %}",
    "  {% include '_partials/card' %}",
    "  {{ include('_partials/card', { item: entry }, with_context = false) }}",
    "  {% include '_partials/card' only %}",
    '{% endfor %}',
    "{% for entry in craft.entries.section('news').with(['image']).limit(5).all() %}",
    "  {% include '_partials/card' %}",
    '{% endfor %}',
    "{% for entry in craft.entries.section('x').limit(5).all() %}",
    '  {# craft-audit-disable-next-line n+1 #}',
    "  {% include '_partials/card' %}",
    '{% endfor %}',
    '',
  ].join('\n'),
  '_partials/card.twig': [
    '{% set img = entry.image.one() %}',
    "{{ item.image.one().url ?? '' }}",
    "{% include '_partials/author' %}",
    '',
  ].join('\n'),
  '_partials/author.twig': '{{ entry.author.fullName }} {{ entry.categories.all()|length }}\n',
};

const EXPECTED = [
  'index.twig:2:entry.image.one()',
  'index.twig:2:entry.categories.all()',
  'index.twig:3:item.image.one()',
  'index.twig:7:entry.categories.all()',
];

test('N+1 queries in included templates are reported on the include inside the loop', async () => {
  const dir = makeTemplates(FILES);
  assert.deepEqual(crossFile(await analyzeTwigTemplates(dir)).sort(), [...EXPECTED].sort());
});

test('cross-file N+1 findings survive a cached run', async () => {
  const dir = makeTemplates(FILES);
  const cacheFile = path.join(dir, '..', `${path.basename(dir)}-cache.json`);
  const first = new AnalysisCache(cacheFile);
  first.load();
  await analyzeTwigTemplates(dir, false, first);
  first.save();

  const second = new AnalysisCache(cacheFile);
  second.load();
  const issues = await analyzeTwigTemplates(dir, false, second);
  assert.equal(second.stats().misses, 0);
  assert.deepEqual(crossFile(issues).sort(), [...EXPECTED].sort());
});

test('editing only the partial updates the cross-file finding', async () => {
  const dir = makeTemplates(FILES);
  const cacheFile = path.join(dir, '..', `${path.basename(dir)}-cache.json`);
  const cache = new AnalysisCache(cacheFile);
  cache.load();
  await analyzeTwigTemplates(dir, false, cache);

  fs.writeFileSync(path.join(dir, '_partials/author.twig'), '{{ entry.categories.eagerly().all()|length }}\n', 'utf8');
  const issues = await analyzeTwigTemplates(dir, false, cache);
  assert.deepEqual(crossFile(issues).sort(), ['index.twig:2:entry.image.one()', 'index.twig:3:item.image.one()']);
});

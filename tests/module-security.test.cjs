const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { analyzeModuleSecurity } = require('../dist/analyzers/module-security');

const FIXTURE = path.join(__dirname, 'fixtures', 'module-security');
const GUEST = 'modules/site/controllers/GuestController.php';

test('module security findings match the fixture controllers', async () => {
  const issues = await analyzeModuleSecurity(FIXTURE);
  const found = issues.map((i) => `${i.ruleId}@${i.file}:${i.line}:${i.severity}`).sort();
  assert.deepEqual(found, [
    `security/controller-anonymous-get-write@${GUEST}:14:high`,
    `security/controller-csrf-disabled@${GUEST}:12:high`,
    `security/controller-open-redirect@${GUEST}:19:medium`,
    `security/php-sql-injection@${GUEST}:40:high`,
    `security/php-sql-injection@${GUEST}:42:high`,
  ]);
});

test('every module security finding has a fingerprint and docs link', async () => {
  for (const issue of await analyzeModuleSecurity(FIXTURE)) {
    assert.ok(issue.fingerprint);
    assert.match(issue.docsUrl, /^https:\/\//);
  }
});

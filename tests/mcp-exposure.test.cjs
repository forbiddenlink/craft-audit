const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { analyzeMcpExposure, readMcpSettings } = require('../dist/analyzers/mcp-exposure');

function project(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'craft-audit-mcp-'));
  for (const [file, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), content);
  }
  return dir;
}

const PUBLIC_YAML = `dateModified: 1
mcp:
  authorizationRoute: /admin/ai/auth
  enabled: true
  publicAllowDrafts: true
  publicAllowInactive: false
  publicAllowRevisions: false
  publicEnabled: true
  publicTools:
    - craft_query
    - stimmt_entries_list
  publicUserGroupHandles:
    - members
  publicRoute: /mcp
system:
  edition: pro
`;

test('readMcpSettings reads scalars and lists under the mcp key only', () => {
  const settings = readMcpSettings(PUBLIC_YAML);
  assert.equal(settings.publicEnabled, 'true');
  assert.deepEqual(settings.publicTools, ['craft_query', 'stimmt_entries_list']);
  assert.equal(settings.edition, undefined);
});

test('public MCP server findings', async () => {
  const issues = await analyzeMcpExposure(project({ 'config/project/project.yaml': PUBLIC_YAML }));
  assert.deepEqual(issues.map((i) => i.ruleId).sort(), [
    'security/mcp-public-plugin-tools',
    'security/mcp-public-unpublished-content',
    'security/mcp-public-user-data',
  ]);
});

test('a disabled public server reports nothing', async () => {
  const yaml = PUBLIC_YAML.replace('publicEnabled: true', 'publicEnabled: false');
  assert.deepEqual(await analyzeMcpExposure(project({ 'config/project/project.yaml': yaml })), []);
});

test('dangerous craft-mcp tools are flagged only when they reach production', async () => {
  const dangerous = async (php) =>
    (await analyzeMcpExposure(project({ 'config/craft-mcp.php': php }))).map((i) => i.message);

  assert.equal((await dangerous("<?php return ['enableDangerousTools' => true];")).length, 1);
  assert.match((await dangerous("<?php return ['*' => ['enableDangerousTools' => true]];"))[0], /'\*'/);
  assert.match(
    (await dangerous("<?php return ['*' => [], 'production' => ['enableDangerousTools' => true]];"))[0],
    /'production'/
  );
  assert.deepEqual(
    await dangerous("<?php return ['*' => ['disabledTools' => ['x']], 'dev' => ['enableDangerousTools' => true], 'production' => ['enableDangerousTools' => false]];"),
    []
  );
});

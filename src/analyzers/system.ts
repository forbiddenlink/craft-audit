import * as fs from 'node:fs';
import * as path from 'node:path';

import { CraftInfo, PluginInfo, SystemIssue } from '../types';
import { collectComposerSystemIssues } from './composer-checks';
import { PHP_BASE_IMAGE } from './php-hardening';
import { craftSupport, oldestSupportedPhp, phpSupport } from '../core/eol';

interface ComposerJson {
  require?: Record<string, string>;
  config?: {
    platform?: {
      php?: string;
    };
  };
}

interface ComposerLock {
  packages?: Array<{
    name: string;
    version: string;
    type?: string;
  }>;
}

interface SystemAnalysisResult {
  craft?: CraftInfo;
  plugins?: PluginInfo[];
  issues: SystemIssue[];
}

const KNOWN_NON_PLUGIN_PACKAGES = new Set([
  'php',
  'craftcms/cms',
  'yiisoft/yii2',
  'vlucas/phpdotenv',
  'composer/installers',
]);

function parseMajorVersion(versionLike?: string): number | undefined {
  if (!versionLike) return undefined;
  const match = versionLike.match(/(\d+)(?:\.\d+)?(?:\.\d+)?/);
  if (!match) return undefined;
  const major = Number(match[1]);
  return Number.isFinite(major) ? major : undefined;
}

function pluginHandleFromPackage(name: string): string {
  const parts = name.split('/');
  return (parts[1] ?? parts[0]).replace(/[^a-zA-Z0-9_-]/g, '-').toLowerCase();
}

function readProjectFile(projectPath: string, relativePath: string): string | undefined {
  try {
    return fs.readFileSync(path.join(projectPath, relativePath), 'utf8');
  } catch {
    return undefined;
  }
}

/**
 * The PHP version the project pins for its own runtime: DDEV config, a .php-version file, or
 * the PHP base image in a Dockerfile or compose file (the last one wins, as in a multi-stage
 * build). Undefined when nothing pins it; the auditor's own PHP says nothing about the site.
 */
function detectProjectPhpVersion(projectPath: string): string | undefined {
  const ddev = readProjectFile(projectPath, '.ddev/config.yaml');
  const ddevVersion = ddev && /^php_version:\s*["']?(\d+\.\d+)/m.exec(ddev);
  if (ddevVersion) return ddevVersion[1];

  const pinned = readProjectFile(projectPath, '.php-version');
  const pinnedVersion = pinned && /^\s*(\d+\.\d+(?:\.\d+)?)/.exec(pinned);
  if (pinnedVersion) return pinnedVersion[1];

  const imageFiles = ['Dockerfile', 'docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml'];
  for (const file of imageFiles) {
    const text = readProjectFile(projectPath, file);
    if (!text) continue;
    let version: string | undefined;
    for (const ref of text.matchAll(/^\s*(?:FROM\s+(?:--\S+\s+)*|image:\s*["']?)(\S+?)["']?\s*(?:\s(?:AS|as)\s+\S+)?$/gm)) {
      const image = PHP_BASE_IMAGE.exec(ref[1]);
      if (image) version = `${image[1]}.${image[2]}`;
    }
    if (version) return version;
  }
  return undefined;
}

function tryReadJson<T>(filePath: string): T | undefined {
  if (!fs.existsSync(filePath)) return undefined;
  try {
    const contents = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(contents) as T;
  } catch {
    return undefined;
  }
}

function findPlugins(composer: ComposerJson, lock: ComposerLock | undefined): PluginInfo[] {
  if (lock?.packages?.length) {
    return lock.packages
      .filter((pkg) => pkg.type === 'craft-plugin')
      .map((pkg) => ({
        name: pkg.name,
        handle: pluginHandleFromPackage(pkg.name),
        version: pkg.version,
        installed: true,
        enabled: true,
      }));
  }

  const requires = composer.require ?? {};
  return Object.entries(requires)
    .filter(([name]) => {
      if (KNOWN_NON_PLUGIN_PACKAGES.has(name)) return false;
      if (name.startsWith('ext-')) return false;
      return name.includes('/');
    })
    .map(([name, version]) => ({
      name,
      handle: pluginHandleFromPackage(name),
      version,
      installed: true,
      enabled: true,
    }));
}

function buildCraftInfo(
  composer: ComposerJson,
  phpVersion: string | undefined
): CraftInfo | undefined {
  const requires = composer.require ?? {};
  const craftVersion = requires['craftcms/cms'];
  if (!craftVersion) return undefined;

  const phpConstraint = composer.config?.platform?.php ?? requires.php ?? 'unknown';
  return {
    version: craftVersion,
    edition: 'unknown',
    updateAvailable: undefined,
    phpVersion: phpVersion ?? phpConstraint,
    dbDriver: 'unknown',
  };
}

function buildIssues(
  projectPath: string,
  composer: ComposerJson | undefined,
  craftInfo: CraftInfo | undefined,
  today: Date = new Date()
): SystemIssue[] {
  const issues: SystemIssue[] = [];

  if (!composer) {
    issues.push({
      severity: 'high',
      category: 'system',
      type: 'composer-missing',
      ruleId: 'system/composer-missing',
      message: 'composer.json was not found in the project root.',
      suggestion: 'Run craft-audit against the Craft CMS project root directory.',
      confidence: 1,
      docsUrl: 'https://craftcms.com/docs/5.x/installation',
      evidence: { details: `Expected file: ${path.join(projectPath, 'composer.json')}` },
      fingerprint: `system/composer-missing:${projectPath}`,
    });
    return issues;
  }

  if (!craftInfo) {
    issues.push({
      severity: 'medium',
      category: 'system',
      type: 'craft-not-detected',
      ruleId: 'system/craft-not-detected',
      message: 'Could not detect craftcms/cms in composer requirements.',
      suggestion: 'Verify this repository is a Craft CMS project and composer.json is complete.',
      confidence: 0.95,
      docsUrl: 'https://craftcms.com/docs/5.x/installation',
      fingerprint: `system/craft-not-detected:${projectPath}`,
    });
    return issues;
  }

  const craftMajor = parseMajorVersion(craftInfo.version);
  const craftStatus = craftMajor !== undefined ? craftSupport(craftMajor, today) : undefined;
  if (craftMajor !== undefined && craftMajor <= 3) {
    const ended = craftStatus?.endsOn ? ` Security support ended ${craftStatus.endsOn}.` : '';
    issues.push({
      severity: 'high',
      category: 'system',
      type: 'craft5-incompatible',
      ruleId: 'system/craft-version-legacy',
      message: `Craft CMS appears to be on an older major range (${craftInfo.version}).${ended}`,
      suggestion: 'Plan an upgrade path before adding new plugin dependencies.',
      confidence: 0.8,
      docsUrl: 'https://craftcms.com/docs/5.x/upgrade',
      fingerprint: `system/craft-version-legacy:${craftInfo.version}`,
    });
  } else if (craftMajor === 4 && craftStatus?.state === 'eol') {
    issues.push({
      severity: 'high',
      category: 'system',
      type: 'craft-eol',
      ruleId: 'system/craft-eol',
      message: `Craft CMS ${craftMajor} (${craftInfo.version}) stopped receiving security fixes on ${craftStatus.endsOn}.`,
      suggestion: 'Upgrade to Craft 5. Vulnerabilities found in Craft 4 after that date are not patched.',
      confidence: 0.85,
      docsUrl: 'https://craftcms.com/knowledge-base/supported-versions',
      fingerprint: `system/craft-eol:${craftInfo.version}`,
    });
  } else if (craftMajor === 4) {
    issues.push({
      severity: 'info',
      category: 'system',
      type: 'update-available',
      ruleId: 'system/craft-major-upgrade-candidate',
      message: `Craft CMS major range is ${craftInfo.version}.`,
      suggestion: 'Evaluate a Craft 5 upgrade roadmap if you need latest platform features.',
      confidence: 0.7,
      docsUrl: 'https://craftcms.com/docs/5.x/upgrade',
      fingerprint: `system/craft-major-upgrade-candidate:${craftInfo.version}`,
    });
  }

  if (/-(?:alpha|beta|rc)\b|@(?:alpha|beta|rc|dev)\b|^dev-/i.test(craftInfo.version)) {
    issues.push({
      severity: 'medium',
      category: 'system',
      type: 'craft-prerelease',
      ruleId: 'system/craft-prerelease',
      message: `Craft CMS ${craftInfo.version} is a pre-release build.`,
      suggestion: craftMajor !== undefined && craftMajor >= 6
        ? 'Craft 6 rebuilds Craft on Laravel and is not stable yet. Keep production on Craft 5, which stays supported as an LTS release, until Craft 6 ships a stable version.'
        : 'Run a stable Craft release in production. Pre-releases get no security advisories or support window.',
      confidence: 0.9,
      docsUrl: 'https://craftcms.com/knowledge-base/supported-versions',
      fingerprint: `system/craft-prerelease:${craftInfo.version}`,
    });
  }

  const phpMajor = parseMajorVersion(craftInfo.phpVersion);
  if (phpMajor !== undefined && phpMajor < 8) {
    issues.push({
      severity: 'medium',
      category: 'system',
      type: 'php-version',
      ruleId: 'system/php-version-old',
      message: `Detected PHP version/constraint ${craftInfo.phpVersion}, which is likely too old for modern Craft releases.`,
      suggestion: `Target PHP ${oldestSupportedPhp(today)}+ for new Craft 5 projects and CI runners.`,
      confidence: 0.85,
      docsUrl: 'https://craftcms.com/docs/5.x/requirements',
      fingerprint: `system/php-version-old:${craftInfo.phpVersion}`,
    });
  }

  issues.push(...platformPhpIssues(composer, today));

  return issues;
}

/**
 * composer.json `config.platform.php` is the PHP version Composer resolves
 * dependencies for, which teams set to match production. Flag it when that
 * version is past or near the end of security support.
 */
function platformPhpIssues(composer: ComposerJson, today: Date): SystemIssue[] {
  const declared = composer.config?.platform?.php;
  const match = declared ? /^(\d+)\.(\d+)/.exec(declared) : null;
  if (!declared || !match) return [];
  const version = `${match[1]}.${match[2]}`;
  const status = phpSupport(Number(match[1]), Number(match[2]), today);
  const evidence = { details: `composer.json config.platform.php = ${declared}` };

  if (status.state === 'eol') {
    const ended = status.endsOn ? ` on ${status.endsOn}` : '';
    return [
      {
        severity: 'high',
        category: 'system',
        type: 'php-version',
        ruleId: 'system/php-platform-eol',
        message: `composer.json targets PHP ${version}, which stopped receiving security fixes${ended}.`,
        suggestion: 'Upgrade production to a supported PHP version, then raise config.platform.php to match.',
        confidence: 0.8,
        docsUrl: 'https://www.php.net/supported-versions.php',
        evidence,
        fingerprint: `system/php-platform-eol:${version}`,
      },
    ];
  }
  if (status.state === 'ending-soon') {
    return [
      {
        severity: 'medium',
        category: 'system',
        type: 'php-version',
        ruleId: 'system/php-platform-eol-soon',
        message: `composer.json targets PHP ${version}, whose security support ends ${status.endsOn}.`,
        suggestion: 'Plan the PHP upgrade before that date, then raise config.platform.php to match.',
        confidence: 0.8,
        docsUrl: 'https://www.php.net/supported-versions.php',
        evidence,
        fingerprint: `system/php-platform-eol-soon:${version}`,
      },
    ];
  }
  return [];
}

export const __testUtils = {
  detectProjectPhpVersion,
  parseMajorVersion,
  pluginHandleFromPackage,
  findPlugins,
  buildCraftInfo,
  buildIssues,
  platformPhpIssues,
  tryReadJson,
};

export async function collectSystemInfo(
  projectPath: string,
  verbose = false
): Promise<SystemAnalysisResult> {
  const composerPath = path.join(projectPath, 'composer.json');
  const lockPath = path.join(projectPath, 'composer.lock');

  const composer = tryReadJson<ComposerJson>(composerPath);
  const lock = tryReadJson<ComposerLock>(lockPath);
  const phpVersion = detectProjectPhpVersion(projectPath);

  const craft = composer ? buildCraftInfo(composer, phpVersion) : undefined;
  const plugins = composer ? findPlugins(composer, lock) : [];
  const issues = buildIssues(projectPath, composer, craft);

  if (composer) {
    const composerIssues = await collectComposerSystemIssues(projectPath, verbose);
    issues.push(...composerIssues);
  }

  if (verbose) {
    const pluginCount = plugins.length;
    process.stderr.write(
      `[system] php=${phpVersion ?? 'unknown'} craft=${craft?.version ?? 'unknown'} plugins=${pluginCount}\n`
    );
  }

  return {
    craft,
    plugins,
    issues,
  };
}

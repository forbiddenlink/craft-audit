#!/usr/bin/env node
/**
 * Craft Audit CLI
 * Comprehensive audit tool for Craft CMS projects
 */

import { Command } from 'commander';
import chalk from 'chalk';
import ora from 'ora';

// Respect NO_COLOR environment variable (https://no-color.org/)
// Also check for TERM=dumb and CI environments without color support
if (process.env.NO_COLOR !== undefined || process.env.TERM === 'dumb') {
  chalk.level = 0;
}
import * as path from 'node:path';
import * as fs from 'node:fs';

import { analyzeTwigTemplates } from './analyzers/twig';
import { runVisualRegression } from './analyzers/visual';
import { ConsoleReporter } from './reporters/console';
import {
  SUPPORTED_OUTPUT_FORMATS,
  SUPPORTED_AUDIT_CI_OUTPUT_FORMATS,
  SUPPORTED_RECOMMEND_OUTPUT_FORMATS,
} from './core/config';
import { TOOL_VERSION } from './core/version';
import { logger, isLogLevel } from './core/logger';
import { AuditCommandOptions } from './types';
import { executeAuditCommand } from './commands/audit';
import { executeRecommendConfigCommand, RecommendConfigCommandOptions } from './commands/recommend-config';
import { executeInitCommand } from './commands/init';
import { executeUpdateCvesCommand } from './commands/update-cves';
import { scanForCompromise } from './analyzers/ioc';
import { summarizeIssues } from './core/summary';
import { executeListRulesCommand, ListRulesCommandOptions } from './commands/list-rules';
import { executeExplainCommand } from './commands/explain';

// Graceful shutdown on SIGINT (Ctrl+C) and SIGTERM
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    process.stdout.write('\n');
    process.exitCode = signal === 'SIGINT' ? 130 : 143;
    process.exit();
  });
}

interface TemplatesCommandOptions {
  verbose?: boolean;
  output?: string;
}

interface VisualCommandOptions {
  pages: string;
  output: string;
}

const program = new Command();

function collectOptionSources(command: Command): Record<string, string | undefined> {
  const sources: Record<string, string | undefined> = {};
  for (const option of command.options) {
    const key = option.attributeName();
    sources[key] = command.getOptionValueSource(key);
  }
  return sources;
}

function parsePositiveInt(value: string, label: string): number {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`${label} must be a positive number.`);
  }
  return Math.floor(parsed);
}

/** Shared options used by both audit and audit-ci commands. */
function addSharedOptions(cmd: Command): Command {
  return cmd
    .option('-t, --templates <path>', 'Custom templates directory (default: templates/)')
    .option('--skip-templates', 'Skip template analysis')
    .option('--skip-security', 'Skip security analysis')
    .option(
      '--security-file-limit <count>',
      'Limit number of files scanned by the security analyzer',
      (value: string) => parsePositiveInt(value, '--security-file-limit')
    )
    .option('--baseline <path>', 'Path to baseline fingerprint file (default: .craft-audit-baseline.json)')
    .option('--no-baseline', 'Disable baseline suppression')
    .option('--write-baseline [path]', 'Write current findings to a baseline fingerprint file')
    .option('--diff', 'Compare current audit against baseline, showing new/fixed/unchanged issues')
    .option('--debug-profile <path>', 'Path to debug profile JSON used to correlate runtime cost to findings')
    .option('--config <path>', 'Path to craft-audit config file (default: <project>/craft-audit.config.json)')
    .option('--preset <name>', 'Preset profile: strict|balanced|legacy-migration')
    .option('--notify-slack', 'Enable Slack notifications (webhook via config or SLACK_WEBHOOK_URL)')
    .option('--slack-webhook-url <url>', 'Slack incoming webhook URL')
    .option('--slack-send-on <mode>', 'Slack notification mode: always|issues|high')
    .option('--create-clickup-task', 'Enable ClickUp task creation (token via CLICKUP_API_TOKEN)')
    .option('--clickup-list-id <id>', 'ClickUp list ID for task creation')
    .option('--clickup-send-on <mode>', 'ClickUp task mode: always|issues|high')
    .option('--clickup-token-env <name>', 'Env var name for ClickUp API token', 'CLICKUP_API_TOKEN')
    .option('--clickup-only-new', 'Create ClickUp tasks only for findings not previously synced')
    .option('--clickup-state-file <path>', 'State file for ClickUp dedupe (default: .craft-audit-clickup-state.json)')
    .option('--clickup-findings-url <url>', 'URL included in ClickUp task body for findings artifact')
    .option('--create-linear-issue', 'Enable Linear issue creation (token via LINEAR_API_KEY)')
    .option('--linear-team-id <id>', 'Linear team ID for issue creation')
    .option('--linear-send-on <mode>', 'Linear issue mode: always|issues|high')
    .option('--linear-token-env <name>', 'Env var name for Linear API token', 'LINEAR_API_KEY')
    .option('--linear-label-ids <ids>', 'Comma-separated Linear label IDs')
    .option('--linear-project-id <id>', 'Linear project ID')
    .option('--linear-findings-url <url>', 'URL included in Linear issue body for findings artifact')
    .option('--publish-bitbucket', 'Publish Code Insights report+annotations to Bitbucket API')
    .option('--bitbucket-workspace <workspace>', 'Bitbucket workspace slug (defaults from BITBUCKET_REPO_FULL_NAME)')
    .option('--bitbucket-repo-slug <repo>', 'Bitbucket repository slug (defaults from BITBUCKET_REPO_FULL_NAME)')
    .option('--bitbucket-commit <sha>', 'Bitbucket commit SHA (defaults from BITBUCKET_COMMIT)')
    .option('--bitbucket-token-env <name>', 'Env var name for Bitbucket API token', 'BITBUCKET_TOKEN')
    .option('--bitbucket-send-on <mode>', 'Bitbucket publish mode: always|issues|high')
    .option('--bitbucket-report-id <id>', 'Report ID for Bitbucket Code Insights payloads', 'craft-audit')
    .option('--bitbucket-report-link <url>', 'Link included in Bitbucket Code Insights report payload')
    .option('--fix', 'Interactive guided fix mode')
    .option('--batch-fix', 'Non-interactive batch fix mode')
    .option('--dry-run', 'With --batch-fix: report what would change without writing files')
    .option('--fix-dry-run', 'Preview all fixable issues as diffs without applying')
    .option('--safe-only', 'Only apply safe fixes in batch mode')
    .option('--site-url <url>', 'Site URL for HTTP security header checks (opt-in)')
    .option('--cache', 'Enable incremental analysis cache')
    .option('--cache-location <path>', 'Cache file location', '.craft-audit-cache.json')
    .option('--clear-cache', 'Clear the analysis cache and exit')
    .option('--watch', 'Watch for file changes and re-run analysis')
    .option(
      '--watch-debounce <ms>',
      'Debounce time in milliseconds for watch mode (default: 300)',
      (value: string) => parsePositiveInt(value, '--watch-debounce')
    )
    .option('--rules-dir <path>', 'Load custom rules from directory')
    .option('--quality-gate <name>', 'Use a named quality gate profile (strict, recommended, security-only, relaxed, ci)')
    .option('--exit-threshold <level>', 'Fail on severity threshold: none|critical|high|medium|low|info', 'high')
    .option('--generate-csp', 'Generate a recommended Content-Security-Policy header based on template analysis')
    .option('--craft5-migration', 'Check for Craft 4→5 migration issues')
    .option('--log-level <level>', 'Set log level (debug, info, warn, error, silent)', 'info')
    .option('--sarif-category <category>', 'Category for SARIF output (e.g., "security", "templates") for matrix builds')
    .option('--fail-on-regression', 'Fail only on new issues compared to baseline (requires --baseline)')
    .option('-v, --verbose', 'Verbose output');
}

program
  .name('craft-audit')
  .description('Comprehensive audit tool for Craft CMS projects')
  .version(TOOL_VERSION, '-V, --version', 'Show craft-audit version')
  .option('--no-color', 'Disable colored output (also respects NO_COLOR env variable)')
  .hook('preAction', () => {
    // Check --no-color flag (Commander sets this as program.opts().color === false)
    if (program.opts().color === false) {
      chalk.level = 0;
    }
  });

addSharedOptions(
  program
    .command('audit')
    .description('Run a full audit on a Craft CMS project')
    .argument('<path>', 'Path to the Craft CMS project root')
    .option('--changed-only', 'Limit template findings to git-changed template files')
    .option('--base-ref <ref>', 'Git base ref for changed-only mode (example: origin/main)')
    .option('--skip-system', 'Skip system/plugin analysis')
    .option('--skip-visual', 'Skip visual regression testing')
    .option('--production <url>', 'Production URL for visual comparison')
    .option('--staging <url>', 'Staging URL for visual comparison')
)
  .option(
    '-o, --output <format>',
    `Output format: ${SUPPORTED_OUTPUT_FORMATS.join(', ')}`,
    'console'
  )
  .option('--output-file <path>', 'Write final report payload to a file')
  .addHelpText('after', `
Examples:
  $ craft-audit audit /path/to/craft-project
  $ craft-audit audit . --output sarif --output-file report.sarif
  $ craft-audit audit . --site-url https://example.com --preset strict
  $ craft-audit audit . --fix --safe-only
  $ craft-audit audit . --watch --cache
`)
  .action(async (projectPath: string, options: AuditCommandOptions, command: Command) => {
    const logLevel = options.verbose ? 'debug' : (options as Record<string, unknown>).logLevel as string;
    if (logLevel && isLogLevel(logLevel)) logger.setLevel(logLevel);
    await executeAuditCommand(projectPath, {
      ...options,
      title: 'Craft CMS Audit',
      commandName: 'audit',
      optionSources: collectOptionSources(command),
    });
  });

addSharedOptions(
  program
    .command('audit-ci')
    .description('Run CI-optimized audit defaults for pull requests')
    .argument('<path>', 'Path to the Craft CMS project root')
    .option('--include-system', 'Include system/plugin analysis (disabled by default for CI speed)')
    .option('--base-ref <ref>', 'Git base ref (or auto to use CI environment)', 'auto')
)
  .option(
    '-o, --output <format>',
    `Output format: ${SUPPORTED_AUDIT_CI_OUTPUT_FORMATS.join(', ')}`,
    'sarif'
  )
  .option('--output-file <path>', 'Write final report payload to a file', 'craft-audit.sarif')
  .addHelpText('after', `
Examples:
  $ craft-audit audit-ci /path/to/craft-project
  $ craft-audit audit-ci . --baseline --fail-on-regression
  $ craft-audit audit-ci . --output sarif --sarif-category security
`)
  .action(async (projectPath: string, options: AuditCommandOptions & { includeSystem?: boolean }, command: Command) => {
    const logLevel = options.verbose ? 'debug' : (options as Record<string, unknown>).logLevel as string;
    if (logLevel && isLogLevel(logLevel)) logger.setLevel(logLevel);
    await executeAuditCommand(projectPath, {
      ...options,
      changedOnly: true,
      skipSystem: !options.includeSystem,
      skipVisual: true,
      title: 'Craft CMS Audit (CI)',
      commandName: 'audit-ci',
      optionSources: collectOptionSources(command),
    });
  });

program
  .command('templates')
  .description('Analyze Twig templates only')
  .argument('<path>', 'Path to templates directory')
  .option('-v, --verbose', 'Verbose output')
  .option('--output <format>', 'Output format: console or json (issue paths are relative to <path>)', 'console')
  .action(async (templatesPath: string, options: TemplatesCommandOptions) => {
    const absolutePath = path.resolve(templatesPath);
    
    if (!fs.existsSync(absolutePath)) {
      console.error(chalk.red(`Error: Path does not exist: ${absolutePath}`));
      process.exitCode = 1;
      return;
    }

    if (options.output !== 'console' && options.output !== 'json') {
      console.error(chalk.red(`Error: templates supports only console or json output (received "${options.output}").`));
      process.exitCode = 1;
      return;
    }

    if (options.output === 'json') {
      try {
        const issues = await analyzeTwigTemplates(absolutePath, options.verbose);
        process.stdout.write(`${JSON.stringify({ templatesPath: absolutePath, issues }, null, 2)}\n`);
      } catch (error) {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = 1;
      }
      return;
    }

    console.log(chalk.bold.cyan('\n🔍 Craft CMS Template Audit\n'));
    
    const spinner = ora('Analyzing templates...').start();
    
    try {
      const issues = await analyzeTwigTemplates(absolutePath, options.verbose);
      spinner.stop();
      
      const reporter = new ConsoleReporter();
      reporter.reportTemplateIssues(issues);
    } catch (error) {
      spinner.fail('Template analysis failed');
      console.error(chalk.red(error instanceof Error ? error.message : String(error)));
      process.exitCode = 1;
      return;
    }
  });

program
  .command('recommend-config')
  .description('Analyze templates and suggest a tuned craft-audit config')
  .argument('<path>', 'Path to the Craft CMS project root')
  .option('-t, --templates <path>', 'Custom templates directory (default: templates/)')
  .option('--config <path>', 'Path to craft-audit config file (default: <project>/craft-audit.config.json)')
  .option(
    '-o, --output <format>',
    `Output format: ${SUPPORTED_RECOMMEND_OUTPUT_FORMATS.join(', ')}`,
    'console'
  )
  .option('--output-file <path>', 'Write recommendation payload to a file')
  .option('-v, --verbose', 'Verbose output')
  .action(async (projectPath: string, options: RecommendConfigCommandOptions) => {
    await executeRecommendConfigCommand(projectPath, options);
  });

program
  .command('init')
  .description('Create a starter craft-audit.config.json in the project')
  .argument('<path>', 'Path to the Craft CMS project root')
  .action(async (projectPath: string) => {
    await executeInitCommand(projectPath);
  });

program
  .command('visual')
  .description('Run visual regression tests')
  .argument('<production-url>', 'Production URL')
  .argument('<staging-url>', 'Staging URL to compare')
  .option('-p, --pages <paths>', 'Comma-separated list of page paths to test', '/')
  .option('-o, --output <dir>', 'Output directory for screenshots', './backstop_data')
  .action(async (productionUrl: string, stagingUrl: string, options: VisualCommandOptions) => {
    console.log(chalk.bold.cyan('\n📸 Visual Regression Test\n'));
    console.log(chalk.gray(`Production: ${productionUrl}`));
    console.log(chalk.gray(`Staging: ${stagingUrl}\n`));

    const pages = options.pages.split(',').map((p: string) => p.trim());
    
    try {
      const issues = await runVisualRegression(productionUrl, stagingUrl, pages, options.output);
      
      const reporter = new ConsoleReporter();
      reporter.reportVisualIssues(issues);
    } catch (error) {
      console.error(chalk.red('Visual regression test failed:'), error);
      process.exitCode = 1;
      return;
    }
  });

program
  .command('ioc')
  .description('Scan a copy of a server\'s files for signs the site was already compromised')
  .argument('[path]', 'Path to the site files', '.')
  .option('--file-limit <n>', 'Maximum number of files to scan', '20000')
  .option('--json', 'Print findings as JSON')
  .action(async (sitePath: string, options: { fileLimit: string; json?: boolean }) => {
    const absolutePath = path.resolve(sitePath);
    if (!fs.existsSync(absolutePath)) {
      console.error(chalk.red(`Error: Path does not exist: ${absolutePath}`));
      process.exitCode = 1;
      return;
    }
    const fileLimit = Number.parseInt(options.fileLimit, 10);
    if (!Number.isInteger(fileLimit) || fileLimit < 1) {
      console.error(chalk.red('Error: --file-limit must be a positive integer'));
      process.exitCode = 1;
      return;
    }
    const issues = await scanForCompromise(absolutePath, { fileLimit });
    const result = {
      projectPath: absolutePath,
      timestamp: new Date().toISOString(),
      issues,
      summary: summarizeIssues(issues),
    };
    if (options.json) {
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    } else {
      new ConsoleReporter().report(result);
    }
    if (issues.some((issue) => issue.severity !== 'info')) process.exitCode = 1;
  });

program
  .command('update-cves')
  .description('Refresh bundled Craft CMS, plugin and dependency advisories from GitHub and the CISA KEV catalog')
  .action(async () => {
    await executeUpdateCvesCommand();
  });

program
  .command('list-rules')
  .description('List all built-in audit rules')
  .option('-c, --category <category>', 'Filter by category: template, security, system, visual, runtime')
  .option('-s, --severity <severity>', 'Filter by severity: high, medium, low, info')
  .option('--json', 'Output as JSON for scripting')
  .addHelpText('after', `
Examples:
  $ craft-audit list-rules
  $ craft-audit list-rules --category security
  $ craft-audit list-rules --severity high --json
  $ craft-audit list-rules --category template --severity medium
`)
  .action((options: ListRulesCommandOptions) => {
    executeListRulesCommand(options);
  });

program
  .command('explain')
  .description('Show detailed information about a specific rule')
  .argument('<rule-id>', 'The rule ID to explain (e.g., security/csrf-disabled)')
  .addHelpText('after', `
Examples:
  $ craft-audit explain security/csrf-disabled
  $ craft-audit explain template/n-plus-one-loop
  $ craft-audit explain system/composer-audit-advisories
`)
  .action((ruleId: string) => {
    executeExplainCommand(ruleId);
  });

program
  .command('completion')
  .description('Generate shell completion script')
  .argument('[shell]', 'Shell type: bash, zsh, or fish', 'zsh')
  .action((shell: string) => {
    const commands = program.commands.map((c) => c.name()).filter((n) => n !== 'completion');
    if (shell === 'bash') {
      console.log([
        '# craft-audit bash completion',
        '# Add to ~/.bashrc: eval "$(craft-audit completion bash)"',
        '_craft_audit_completions() {',
        `  local commands="${commands.join(' ')}"`,
        '  local cur="${COMP_WORDS[COMP_CWORD]}"',
        '  COMPREPLY=( $(compgen -W "$commands" -- "$cur") )',
        '}',
        'complete -F _craft_audit_completions craft-audit',
      ].join('\n'));
    } else if (shell === 'fish') {
      console.log([
        '# craft-audit fish completion',
        '# Add to ~/.config/fish/completions/craft-audit.fish',
        ...commands.map((c) =>
          `complete -c craft-audit -n '__fish_use_subcommand' -a '${c}' -d 'Run ${c}'`
        ),
      ].join('\n'));
    } else {
      console.log([
        '# craft-audit zsh completion',
        '# Add to ~/.zshrc: eval "$(craft-audit completion zsh)"',
        '_craft_audit() {',
        '  local -a commands',
        `  commands=(${commands.map((c) => `'${c}:Run ${c}'`).join(' ')})`,
        '  _describe "command" commands',
        '}',
        'compdef _craft_audit craft-audit',
      ].join('\n'));
    }
  });

program.parseAsync().catch((error) => {
  console.error(chalk.red(error instanceof Error ? error.message : String(error)));
  process.exitCode = 1;
});

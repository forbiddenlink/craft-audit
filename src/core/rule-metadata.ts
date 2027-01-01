import type { Severity } from '../types';

export type RuleCategory = 'template' | 'security' | 'system' | 'visual' | 'runtime';

export interface RuleMetadata {
  title: string;
  description: string;
  helpUri?: string;
}

/**
 * Extended rule metadata with severity and category information.
 * Used by list-rules and explain commands.
 */
export interface ExtendedRuleMetadata extends RuleMetadata {
  severity: Severity;
  category: RuleCategory;
  examples?: string[];
  fixGuidance?: string;
}

const RULE_METADATA: Record<string, RuleMetadata> = {
  'template/n-plus-one-loop': {
    title: 'Potential N+1 query in loop',
    description: 'Relation field query methods are used inside loops without eager loading.',
    helpUri: 'https://craftcms.com/docs/5.x/development/performance',
  },
  'template/missing-eager-load': {
    title: 'Missing eager loading in loop',
    description: 'Element relations are accessed inside loops without eager loading the relations.',
    helpUri: 'https://craftcms.com/docs/5.x/development/element-queries',
  },
  'template/missing-limit': {
    title: 'Unbounded query in loop',
    description: 'Element query in loop is missing a limit and may fetch excessive rows.',
    helpUri: 'https://craftcms.com/docs/5.x/development/element-queries',
  },
  'template/deprecated-api': {
    title: 'Deprecated Craft/Twig API usage',
    description: 'Template uses deprecated API patterns that should be updated.',
    helpUri: 'https://craftcms.com/docs/5.x/upgrade',
  },
  'template/inefficient-query': {
    title: 'Inefficient element query usage',
    description: 'Template uses a pattern that can be replaced with a more efficient query or eager load.',
    helpUri: 'https://craftcms.com/docs/5.x/development/element-queries',
  },
  'template/mixed-loading-strategy': {
    title: 'Mixed eager loading strategies',
    description: 'Template uses both .with() (upfront eager loading) and .eagerly() (lazy eager loading). Consider standardizing on one approach.',
    helpUri: 'https://craftcms.com/docs/5.x/development/eager-loading.html',
  },
  'template/unknown': {
    title: 'Template analyzer reported an unknown rule',
    description: 'The template analyzer reported an issue without a mapped rule identifier.',
  },
  'security/dev-mode-enabled': {
    title: 'Dev mode enabled in config',
    description: 'Dev mode appears hardcoded to true.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general',
  },
  'security/admin-changes-enabled': {
    title: 'Admin changes enabled in config',
    description: 'allowAdminChanges is enabled in config/general.php.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general',
  },
  'security/dev-mode-enabled-in-production': {
    title: 'Dev mode enabled in production env',
    description: 'Environment indicates production while DEV_MODE is enabled.',
    helpUri: 'https://craftcms.com/docs/5.x/development/configuration',
  },
  'security/debug-output-pattern': {
    title: 'Debug output helper in templates',
    description: 'dump/dd/var_dump calls were found in template or code files.',
    helpUri: 'https://craftcms.com/docs/5.x/development/debugging',
  },
  'template/form-missing-csrf': {
    title: 'Form missing CSRF token',
    description: 'A <form> tag was found without a {{ csrfInput() }} call, leaving it vulnerable to cross-site request forgery.',
    helpUri: 'https://craftcms.com/docs/5.x/development/forms#csrf',
  },
  'security/security-key-committed': {
    title: 'Security key committed to git',
    description: 'A tracked env file holds the Craft security key, so everyone with repository access has it.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#securitykey',
  },
  'security/security-key-in-git-history': {
    title: 'Security key found in git history',
    description: 'An env file with the Craft security key was committed at some point; the key stays exposed until rotated.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#securitykey',
  },
  'security/security-key-reused': {
    title: 'Security key shared between environments',
    description: 'Two env files hold the same Craft security key.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#securitykey',
  },
  'security/twig-callable-injection': {
    title: 'Template injection payload in Twig',
    description: 'A filter receives a PHP function name as a string, or the template reaches into the Twig environment.',
    helpUri: 'https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection',
  },
  'security/open-redirect': {
    title: 'Open redirect from request data',
    description: 'A template redirects to a URL taken from the request.',
    helpUri: 'https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html',
  },
  'security/raw-sql-in-template': {
    title: 'Raw database access in a template',
    description: 'A template uses the database connection or createCommand() directly.',
    helpUri: 'https://craftcms.com/docs/5.x/development/element-queries',
  },
  'security/hardcoded-security-key': {
    title: 'Hardcoded security key in config',
    description: 'The security key appears to be hardcoded rather than loaded from an environment variable.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#securityKey',
  },
  'security/csrf-disabled': {
    title: 'CSRF protection disabled',
    description: 'CSRF protection is disabled in config/general.php, exposing the site to cross-site request forgery attacks.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#enableCsrfProtection',
  },
  'security/dangerous-file-extensions': {
    title: 'Dangerous file extensions allowed',
    description: 'extraAllowedFileExtensions includes potentially dangerous file types that could enable code execution.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#extraAllowedFileExtensions',
  },
  'security/file-scan-truncated': {
    title: 'Security scan truncated by file limit',
    description: 'Security scan hit the configured file limit and may not have inspected all files.',
  },
  'system/composer-missing': {
    title: 'composer.json missing',
    description: 'Project root did not include a composer.json file.',
    helpUri: 'https://craftcms.com/docs/5.x/installation',
  },
  'system/craft-not-detected': {
    title: 'Craft CMS dependency not detected',
    description: 'craftcms/cms was not found in composer requirements.',
    helpUri: 'https://craftcms.com/docs/5.x/installation',
  },
  'system/craft-version-legacy': {
    title: 'Legacy Craft CMS major version detected',
    description: 'Craft CMS major version appears to be 3.x or lower.',
    helpUri: 'https://craftcms.com/docs/5.x/upgrade',
  },
  'system/craft-eol': {
    title: 'Craft CMS version past end of life',
    description: 'The installed Craft CMS major version no longer receives security fixes.',
    helpUri: 'https://craftcms.com/knowledge-base/supported-versions',
  },
  'system/php-platform-eol': {
    title: 'composer.json targets end-of-life PHP',
    description: 'config.platform.php names a PHP version that no longer receives security fixes.',
    helpUri: 'https://www.php.net/supported-versions.php',
  },
  'system/php-platform-eol-soon': {
    title: 'composer.json targets PHP nearing end of life',
    description: 'config.platform.php names a PHP version whose security support ends within a year.',
    helpUri: 'https://www.php.net/supported-versions.php',
  },
  'system/craft-major-upgrade-candidate': {
    title: 'Craft CMS major upgrade available',
    description: 'Craft CMS appears to be on a 4.x release and can be upgraded to 5.x.',
    helpUri: 'https://craftcms.com/docs/5.x/upgrade',
  },
  'system/php-version-old': {
    title: 'Outdated PHP version detected',
    description: 'PHP version/constraint appears to be older than modern Craft CMS requirements.',
    helpUri: 'https://craftcms.com/docs/5.x/requirements',
  },
  'system/composer-tooling-missing': {
    title: 'Composer CLI not available',
    description: 'Composer checks were skipped because composer was not found in PATH.',
    helpUri: 'https://getcomposer.org/doc/00-intro.md',
  },
  'system/composer-validate-errors': {
    title: 'Composer validate errors',
    description: 'composer validate reported schema or metadata errors.',
    helpUri: 'https://getcomposer.org/doc/03-cli.md#validate',
  },
  'system/composer-validate-warnings': {
    title: 'Composer validate warnings',
    description: 'composer validate reported warnings that should be resolved.',
    helpUri: 'https://getcomposer.org/doc/03-cli.md#validate',
  },
  'system/composer-audit-advisories': {
    title: 'Composer security advisories',
    description: 'composer audit reported dependency security advisories.',
    helpUri: 'https://getcomposer.org/doc/03-cli.md#audit',
  },
  'system/composer-audit-advisory': {
    title: 'Security advisory for dependency',
    description: 'A specific security advisory was found for an installed dependency.',
    helpUri: 'https://getcomposer.org/doc/03-cli.md#audit',
  },
  'system/composer-audit-abandoned': {
    title: 'Composer audit abandoned packages',
    description: 'composer audit reported abandoned packages that should be replaced.',
    helpUri: 'https://getcomposer.org/doc/03-cli.md#audit',
  },
  'system/composer-outdated-direct': {
    title: 'Outdated direct dependencies',
    description: 'Direct Composer packages have newer versions available.',
    helpUri: 'https://getcomposer.org/doc/03-cli.md#outdated',
  },
  'security/known-cve': {
    title: 'Known Craft CMS CVE detected',
    description: 'The installed Craft CMS version is affected by a known security vulnerability.',
    helpUri: 'https://github.com/advisories',
  },
  'security/plugin-cve': {
    title: 'Known Craft plugin vulnerability detected',
    description: 'An installed Craft plugin version is affected by a published security advisory.',
    helpUri: 'https://github.com/advisories?query=ecosystem%3Acomposer',
  },
  'security/dependency-cve': {
    title: 'Known vulnerability in a Craft dependency',
    description: 'A library installed with Craft (Yii, Twig, Guzzle, Symfony and others) is affected by a published security advisory.',
    helpUri: 'https://github.com/advisories?query=ecosystem%3Acomposer',
  },
  'security/allow-updates-enabled': {
    title: 'Auto-updates enabled in config',
    description: 'allowUpdates is enabled, permitting CMS and plugin updates from the control panel.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#allowupdates',
  },
  'security/template-caching-disabled': {
    title: 'Template caching disabled',
    description: 'Template caching is turned off, impacting performance and potentially indicating dev config in production.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#enabletemplatecaching',
  },
  'security/test-email-configured': {
    title: 'Test email address configured',
    description: 'testToEmailAddress is set, redirecting all system emails to a test address.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#testtoemailaddress',
  },
  'security/powered-by-header': {
    title: 'Powered-by header enabled',
    description: 'sendPoweredByHeader exposes Craft CMS in HTTP response headers.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#sendpoweredbyheader',
  },
  'security/default-cp-trigger': {
    title: 'Default control panel URL',
    description: 'The control panel URL uses the default "admin" trigger, making it easily discoverable.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#cptrigger',
  },
  'security/insecure-site-url': {
    title: 'Site URL uses HTTP',
    description: 'The site URL is configured with HTTP instead of HTTPS, risking data interception.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general#aliases',
  },
  'security/missing-hsts': {
    title: 'Missing HSTS Header',
    description: 'Strict-Transport-Security header is missing or has a weak max-age value.',
  },
  'security/missing-x-content-type-options': {
    title: 'Missing X-Content-Type-Options',
    description: 'X-Content-Type-Options header is missing or not set to nosniff.',
  },
  'security/missing-x-frame-options': {
    title: 'Missing X-Frame-Options',
    description: 'X-Frame-Options header is missing, site may be vulnerable to clickjacking.',
  },
  'security/missing-csp': {
    title: 'Missing Content-Security-Policy',
    description: 'Content-Security-Policy header is missing, reducing defense against XSS.',
  },
  'security/missing-referrer-policy': {
    title: 'Missing Referrer-Policy',
    description: 'Referrer-Policy header is missing, referrer information may leak.',
  },
  'security/missing-permissions-policy': {
    title: 'Missing Permissions-Policy',
    description: 'Permissions-Policy header is missing, browser features are not restricted.',
  },
  'security/server-header-exposed': {
    title: 'Server Header Exposed',
    description: 'Server header reveals web server software and version.',
  },
  'security/x-powered-by-exposed': {
    title: 'X-Powered-By Exposed',
    description: 'X-Powered-By header reveals technology stack information.',
  },
  'security/http-header-check-failed': {
    title: 'HTTP Header Check Failed',
    description: 'Could not connect to site URL to check security headers.',
  },
  'security/world-readable-config': {
    title: 'World-readable sensitive file',
    description: 'A sensitive configuration file has overly permissive file permissions.',
  },
  'security/sensitive-file-in-webroot': {
    title: 'Sensitive file in web root',
    description: 'A sensitive file is present in the web-accessible directory.',
  },
  'security/world-readable-storage': {
    title: 'World-readable storage directory',
    description: 'The storage directory has overly permissive permissions.',
  },
  'security/cors-wildcard-origin': {
    title: 'CORS Wildcard Origin',
    description: 'Access-Control-Allow-Origin is set to *, allowing any website to make requests.',
  },
  'security/cors-credentials-wildcard': {
    title: 'CORS Credentials with Wildcard',
    description: 'CORS allows credentials with wildcard origin, indicating a security misconfiguration.',
  },
  'security/deprecated-x-xss-protection': {
    title: 'Deprecated X-XSS-Protection Header',
    description: 'X-XSS-Protection header is deprecated per OWASP 2025 guidelines and should be removed.',
    helpUri: 'https://owasp.org/www-project-secure-headers/',
  },
  'security/hsts-preload-not-eligible': {
    title: 'HSTS Preload Not Eligible',
    description: 'HSTS header does not meet browser preload list requirements.',
    helpUri: 'https://hstspreload.org/',
  },
  'security/csp-report-only-mode': {
    title: 'CSP in Report-Only Mode',
    description: 'Content-Security-Policy is only in Report-Only mode without an enforcing policy.',
    helpUri: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy-Report-Only',
  },
  'template/img-missing-alt': {
    title: 'Image missing alt attribute',
    description: 'An <img> tag is missing the alt attribute required for accessibility.',
    helpUri: 'https://www.w3.org/WAI/tutorials/images/',
  },
  'template/input-missing-label': {
    title: 'Form input missing accessible label',
    description: 'A form input element is missing an associated label or aria-label.',
    helpUri: 'https://www.w3.org/WAI/tutorials/forms/labels/',
  },
  'template/empty-link': {
    title: 'Empty link with no text',
    description: 'A link element has no visible text or aria-label for screen readers.',
    helpUri: 'https://www.w3.org/WAI/WCAG21/Techniques/html/H30',
  },
  'template/missing-lang': {
    title: 'HTML missing lang attribute',
    description: 'The <html> element is missing the lang attribute for screen reader language identification.',
    helpUri: 'https://www.w3.org/WAI/WCAG21/Techniques/html/H57',
  },
  'visual/backstop-missing': {
    title: 'BackstopJS execution unavailable',
    description: 'BackstopJS could not be executed because Node/npm tooling was missing.',
    helpUri: 'https://github.com/garris/BackstopJS',
  },
  'visual/reference-missing': {
    title: 'Backstop reference images missing',
    description: 'Reference images were missing for visual comparison runs.',
    helpUri: 'https://github.com/garris/BackstopJS',
  },
  'visual/regression-detected': {
    title: 'Visual regression detected',
    description: 'BackstopJS reported a visual diff or runtime failure.',
    helpUri: 'https://github.com/garris/BackstopJS',
  },
  'runtime/template-analyzer-failed': {
    title: 'Template analyzer execution failed',
    description: 'Template scan did not complete and findings are incomplete.',
  },
  'runtime/system-analyzer-failed': {
    title: 'System analyzer execution failed',
    description: 'System/dependency scan did not complete and findings are incomplete.',
  },
  'runtime/security-analyzer-failed': {
    title: 'Security analyzer execution failed',
    description: 'Security scan did not complete and findings are incomplete.',
  },
  'runtime/visual-analyzer-failed': {
    title: 'Visual analyzer execution failed',
    description: 'Visual regression scan did not complete and findings are incomplete.',
  },
  'security/php-register-argc-argv': {
    title: 'register_argc_argv enabled',
    description: 'register_argc_argv = On lets CVE-2024-56145 run code without authentication on Craft CMS below 3.9.14, 4.13.2 or 5.5.2.',
    helpUri: 'https://www.php.net/manual/en/ini.core.php#ini.register-argc-argv',
  },
  'security/php-display-errors': {
    title: 'display_errors enabled',
    description: 'display_errors = On can leak file paths, queries and credentials to visitors.',
    helpUri: 'https://www.php.net/manual/en/errorfunc.configuration.php#ini.display-errors',
  },
  'security/php-expose-php': {
    title: 'expose_php enabled',
    description: 'expose_php = On adds the PHP version to the X-Powered-By response header.',
    helpUri: 'https://www.php.net/manual/en/ini.core.php#ini.expose-php',
  },
  'security/php-allow-url-include': {
    title: 'allow_url_include enabled',
    description: 'allow_url_include = On lets include and require load remote URLs, which turns file inclusion bugs into remote code execution.',
    helpUri: 'https://www.php.net/manual/en/filesystem.configuration.php#ini.allow-url-include',
  },
  'security/php-dangerous-functions-unrestricted': {
    title: 'disable_functions explicitly empty',
    description: 'disable_functions is set to empty, so exec, system and passthru stay available.',
    helpUri: 'https://www.php.net/manual/en/ini.core.php#ini.disable-functions',
  },
  'security/php-session-cookie-insecure': {
    title: 'Insecure PHP session cookie flags',
    description: 'session.cookie_secure or session.cookie_httponly is off, so session cookies can travel over HTTP or be read by JavaScript.',
    helpUri: 'https://www.php.net/manual/en/session.configuration.php#ini.session.cookie-secure',
  },
  'security/docker-runs-as-root': {
    title: 'Container runs as root',
    description: 'The final Dockerfile stage has no USER instruction, or ends with USER root.',
    helpUri: 'https://docs.docker.com/build/building/best-practices/#user',
  },
  'security/docker-php-eol-image': {
    title: 'End-of-life PHP base image',
    description: 'The Dockerfile uses a php image at 8.1 or older, which no longer receives security fixes.',
    helpUri: 'https://www.php.net/supported-versions.php',
  },
  'security/ioc-known-malware': {
    title: 'Known malware indicator (Mimo campaign)',
    description: 'A file name or file content matches a public indicator of the Mimo campaign, which exploited CVE-2025-32432 in Craft CMS.',
    helpUri: 'https://github.com/craftcms/cms/security/advisories/GHSA-f3gw-9ww9-jmc3',
  },
  'security/ioc-php-in-public-uploads': {
    title: 'PHP file in an upload, asset or storage folder',
    description: 'An executable PHP file sits under a web upload or asset folder, cpresources or storage. Craft never needs PHP there.',
    helpUri: 'https://craftcms.com/knowledge-base/securing-craft',
  },
  'security/ioc-webshell-pattern': {
    title: 'Webshell pattern in a PHP file',
    description: 'A PHP file passes request data to eval, assert or a process function, or decodes data straight into eval.',
    helpUri: 'https://attack.mitre.org/techniques/T1505/003/',
  },
  'security/ioc-twig-template-injection': {
    title: 'Twig template injection payload',
    description: 'A template contains a known Twig server-side template injection payload such as _self.env or filter(\'system\').',
    helpUri: 'https://portswigger.net/research/server-side-template-injection',
  },
  'security/ioc-scan-truncated': {
    title: 'Compromise scan truncated',
    description: 'The compromise scan reached its file limit, so results are incomplete.',
    helpUri: 'https://craftcms.com/knowledge-base/securing-craft',
  },
  'security/composer-allow-plugins-wildcard': {
    title: 'Composer allow-plugins wildcard',
    description: 'config.allow-plugins is true or uses a wildcard, so any newly added dependency can run code during composer install.',
    helpUri: 'https://getcomposer.org/doc/06-config.md#allow-plugins',
  },
  'security/composer-plugin-untrusted': {
    title: 'Unreviewed Composer plugin installed',
    description: 'composer.lock contains a composer-plugin package that is not on the known-safe list. Plugins run code during install and update.',
    helpUri: 'https://getcomposer.org/doc/articles/plugins.md',
  },
  'security/composer-audit-disabled': {
    title: 'Composer security audit weakened',
    description: 'config.audit turns off insecure-package blocking, ignores abandoned packages, or ignores specific advisories.',
    helpUri: 'https://getcomposer.org/doc/06-config.md#audit',
  },
  'security/composer-secure-http-disabled': {
    title: 'Composer secure-http disabled or HTTP repository',
    description: 'config.secure-http is false or a repository uses http://, so packages can be tampered with in transit.',
    helpUri: 'https://getcomposer.org/doc/06-config.md#secure-http',
  },
  'security/composer-vcs-repository': {
    title: 'Composer repository bypasses Packagist',
    description: 'A vcs, git, path, inline package or artifact repository bypasses Packagist and its advisory data.',
    helpUri: 'https://getcomposer.org/doc/05-repositories.md',
  },
  'security/composer-no-audit-in-ci': {
    title: 'Composer audit disabled in CI or build files',
    description: 'COMPOSER_NO_AUDIT=1 or --no-audit turns off the Composer security audit in a CI, Docker, deploy or script file.',
    helpUri: 'https://getcomposer.org/doc/03-cli.md#audit',
  },
  'security/composer-lock-missing': {
    title: 'composer.lock missing',
    description: 'composer.json exists without composer.lock, so installs are not reproducible and cannot be checked against pinned versions.',
    helpUri: 'https://getcomposer.org/doc/01-basic-usage.md#commit-your-composer-lock-file-to-version-control',
  },
  'security/composer-minimum-stability-dev': {
    title: 'Composer allows unstable releases',
    description: 'minimum-stability is dev or alpha without prefer-stable: true, so unstable releases can be installed.',
    helpUri: 'https://getcomposer.org/doc/04-schema.md#minimum-stability',
  },
  'security/exposed-env-file': {
    title: 'Exposed .env file',
    description: 'The .env file is publicly readable and can leak the security key, database credentials and other secrets.',
    helpUri: 'https://craftcms.com/knowledge-base/securing-craft',
  },
  'security/exposed-git-directory': {
    title: 'Exposed .git directory',
    description: 'The .git directory is served publicly, so source code and history can be downloaded.',
    helpUri: 'https://craftcms.com/knowledge-base/securing-craft',
  },
  'security/exposed-composer-files': {
    title: 'Exposed Composer files',
    description: 'composer.json or composer.lock is publicly readable and reveals exact package versions.',
    helpUri: 'https://craftcms.com/knowledge-base/securing-craft',
  },
  'security/exposed-storage': {
    title: 'Exposed storage directory',
    description: 'Files under storage/ (logs, runtime) are publicly accessible and can leak paths, queries and tokens.',
    helpUri: 'https://craftcms.com/knowledge-base/securing-craft',
  },
  'security/directory-listing': {
    title: 'Directory listing enabled',
    description: 'The web server lists directory contents (seen on /cpresources/).',
    helpUri: 'https://craftcms.com/knowledge-base/securing-craft',
  },
  'security/control-panel-public': {
    title: 'Control panel reachable from the internet',
    description: 'The control panel responds at the default /admin path.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/config/general.html#cptrigger',
  },
  'security/nginx-vulnerable': {
    title: 'nginx release with known vulnerabilities',
    description: 'The live Server header or a Docker image tag shows an nginx release affected by a bundled server advisory, such as NGINX2Root (CVE-2026-123007).',
    helpUri: 'https://nginx2root.com/',
  },
  'security/nginx-version-hidden': {
    title: 'nginx with HTTP/2 and a hidden version',
    description: 'The live site runs nginx with HTTP/2 on and hides its version, so the audit cannot confirm it has current security fixes.',
    helpUri: 'https://nginx.org/en/security_advisories.html',
  },
  'security/php-eol-live': {
    title: 'Live site runs end-of-life PHP',
    description: 'The site reports a PHP version that no longer receives security fixes.',
    helpUri: 'https://www.php.net/supported-versions.php',
  },
  'security/php-eol-soon': {
    title: 'Live site PHP nearing end of life',
    description: 'The site reports a PHP version whose security support ends within a year.',
    helpUri: 'https://www.php.net/supported-versions.php',
  },
  'security/xss-raw-output': {
    title: 'Unescaped output with |raw',
    description: 'Output passes through |raw, so HTML in the value reaches the page unescaped. High severity when the value comes from the request.',
    helpUri: 'https://craftcms.com/docs/5.x/development/twig#escaping',
  },
  'security/ssti-dynamic-include': {
    title: 'Dynamic template path or template_from_string()',
    description: 'A template name or template source is built from a variable, which can allow server-side template injection if the value is user-controlled.',
    helpUri: 'https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection',
  },
  'template/dump-call': {
    title: 'dump() left in a template',
    description: 'dump() prints internal data when devMode is on and should not ship.',
    helpUri: 'https://craftcms.com/docs/5.x/development/twig#debugging',
  },
  'template/include-tag': {
    title: '{% include %} tag instead of include()',
    description: 'Twig recommends the include() function, which supports the same options and can be used in expressions.',
    helpUri: 'https://twig.symfony.com/doc/3.x/functions/include.html',
  },
  'template/any-status-query': {
    title: 'Query returns elements of every status',
    description: 'status(null) or anyStatus() returns disabled, pending and expired elements. Element queries already default to live elements.',
    helpUri: 'https://docs.craftcms.com/api/v5/craft-elements-db-entryquery.html#method-status',
  },
  'runtime/plugin-security-failed': {
    title: 'Plugin vulnerability scan failed',
    description: 'Plugin and dependency advisory matching did not complete and findings are incomplete.',
  },
  'security/controller-anonymous-get-write': {
    title: 'Anonymous controller action writes on GET',
    description: 'A controller action that anonymous visitors can call saves or deletes data without requiring POST, so it has no CSRF protection.',
    helpUri: 'https://craftcms.com/docs/5.x/extend/controllers.html',
  },
  'security/controller-csrf-disabled': {
    title: 'Controller disables CSRF validation',
    description: 'A custom controller sets enableCsrfValidation to false, so its POST actions accept forged cross-site requests.',
    helpUri: 'https://craftcms.com/docs/5.x/extend/controllers.html',
  },
  'security/php-sql-injection': {
    title: 'SQL built from a variable',
    description: 'Custom PHP builds a SQL condition or command by inserting a variable into the query string.',
    helpUri: 'https://www.yiiframework.com/doc/guide/2.0/en/db-query-builder#where',
  },
  'security/controller-open-redirect': {
    title: 'Controller redirects to a request parameter',
    description: 'A controller passes a URL from the request straight to redirect(), letting attackers send visitors to any site.',
    helpUri: 'https://craftcms.com/docs/5.x/extend/controllers.html',
  },
  'runtime/module-security-failed': {
    title: 'Module code check failed',
    description: 'Custom module and controller checks did not complete and findings are incomplete.',
  },
  'security/mcp-public-unpublished-content': {
    title: 'Public MCP server exposes unpublished content',
    description: "Craft's public MCP server lets anonymous callers query drafts, revisions or disabled elements.",
    helpUri: 'https://craftcms.com/docs/5.x/system/mcp.html#public-server',
  },
  'security/mcp-public-user-data': {
    title: 'Public MCP server exposes users',
    description: "Craft's public MCP server includes user groups in the content anonymous callers can query.",
    helpUri: 'https://craftcms.com/docs/5.x/system/mcp.html#public-server',
  },
  'security/mcp-public-plugin-tools': {
    title: 'Public MCP server offers plugin tools',
    description: 'Plugin-provided tools are approved for anonymous callers; plugins decide what those tools return.',
    helpUri: 'https://craftcms.com/docs/5.x/system/mcp.html#public-server',
  },
  'security/mcp-dangerous-tools': {
    title: 'craft-mcp dangerous tools on in production',
    description: 'config/craft-mcp.php enables PHP execution, raw SQL, GraphQL mutations and backups outside a development environment.',
    helpUri: 'https://github.com/stimmtdigital/craft-mcp/blob/main/docs/configuration.md#production',
  },
  'system/craft-prerelease': {
    title: 'Pre-release Craft version',
    description: 'The project requires an alpha, beta or RC build of Craft CMS.',
    helpUri: 'https://craftcms.com/knowledge-base/supported-versions',
  },
  'runtime/mcp-exposure-failed': {
    title: 'MCP exposure check failed',
    description: 'MCP exposure checks did not complete and findings are incomplete.',
  },
  'security/cache-user-specific': {
    title: 'Per-visitor content inside {% cache %}',
    description: 'A {% cache %} block contains currentUser, a CSRF token, session or request data, so one visitor\'s output is cached and served to others.',
    helpUri: 'https://craftcms.com/docs/5.x/reference/twig/tags.html#cache',
  },
  'runtime/php-hardening-failed': {
    title: 'PHP hardening check failed',
    description: 'PHP and container hardening checks did not complete and findings are incomplete.',
  },
  'runtime/composer-supply-chain-failed': {
    title: 'Composer supply-chain check failed',
    description: 'Composer supply-chain checks did not complete and findings are incomplete.',
  },
  'runtime/exposure-probes-failed': {
    title: 'Exposure probes failed',
    description: 'Live exposure probes did not complete and findings are incomplete.',
  },
  'runtime/craft5-migration-failed': {
    title: 'Craft 5 migration check failed',
    description: 'Craft 4 to 5 migration checks did not complete and findings are incomplete.',
  },
};

export function getRuleMetadata(ruleId: string): RuleMetadata | undefined {
  return RULE_METADATA[ruleId];
}

/**
 * Extended rule metadata with severity and category.
 * Severity is derived from the rule ID prefix.
 */
const EXTENDED_RULE_METADATA: Record<string, ExtendedRuleMetadata> = {
  // Template rules - performance
  'template/n-plus-one-loop': {
    ...RULE_METADATA['template/n-plus-one-loop'],
    severity: 'high',
    category: 'template',
    examples: [
      '{% for entry in entries %}\n  {{ entry.author.name }} {# N+1: author is fetched per iteration #}\n{% endfor %}',
    ],
    fixGuidance: 'Use .with() to eager load relations: craft.entries().with(["author"]).all()',
  },
  'template/missing-eager-load': {
    ...RULE_METADATA['template/missing-eager-load'],
    severity: 'medium',
    category: 'template',
    examples: [
      '{% for entry in entries %}\n  {% for asset in entry.images.all() %} {# fetches images per entry #}\n{% endfor %}',
    ],
    fixGuidance: 'Add .with(["images"]) to the parent query to eager load the relation.',
  },
  'template/missing-limit': {
    ...RULE_METADATA['template/missing-limit'],
    severity: 'medium',
    category: 'template',
    examples: [
      '{% for entry in craft.entries().all() %} {# no limit - could fetch thousands #}',
    ],
    fixGuidance: 'Add .limit(N) to queries to prevent fetching excessive rows.',
  },
  'template/deprecated-api': {
    ...RULE_METADATA['template/deprecated-api'],
    severity: 'low',
    category: 'template',
    fixGuidance: 'Check Craft CMS upgrade documentation for migration paths.',
  },
  'template/inefficient-query': {
    ...RULE_METADATA['template/inefficient-query'],
    severity: 'medium',
    category: 'template',
    fixGuidance: 'Review query patterns and consider eager loading or query optimization.',
  },
  'template/mixed-loading-strategy': {
    ...RULE_METADATA['template/mixed-loading-strategy'],
    severity: 'info',
    category: 'template',
    fixGuidance: 'Standardize on either .with() or .eagerly() for consistent performance behavior.',
  },
  'template/unknown': {
    ...RULE_METADATA['template/unknown'],
    severity: 'info',
    category: 'template',
  },
  'template/form-missing-csrf': {
    ...RULE_METADATA['template/form-missing-csrf'],
    severity: 'high',
    category: 'template',
    examples: [
      '<form method="post">\n  {# Missing: {{ csrfInput() }} #}\n</form>',
    ],
    fixGuidance: 'Add {{ csrfInput() }} inside all POST forms.',
  },
  'template/img-missing-alt': {
    ...RULE_METADATA['template/img-missing-alt'],
    severity: 'medium',
    category: 'template',
    examples: ['<img src="photo.jpg">'],
    fixGuidance: 'Add alt="" for decorative images or descriptive alt text for informative images.',
  },
  'template/input-missing-label': {
    ...RULE_METADATA['template/input-missing-label'],
    severity: 'medium',
    category: 'template',
    fixGuidance: 'Add a <label for="id"> or aria-label attribute to form inputs.',
  },
  'template/empty-link': {
    ...RULE_METADATA['template/empty-link'],
    severity: 'medium',
    category: 'template',
    fixGuidance: 'Add visible text or aria-label to link elements.',
  },
  'template/missing-lang': {
    ...RULE_METADATA['template/missing-lang'],
    severity: 'low',
    category: 'template',
    examples: ['<html> {# Missing lang attribute #}'],
    fixGuidance: 'Add lang="en" (or appropriate language code) to the <html> element.',
  },

  // Security rules
  'security/dev-mode-enabled': {
    ...RULE_METADATA['security/dev-mode-enabled'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Use environment variable: "devMode" => App::env("DEV_MODE") ?? false',
  },
  'security/admin-changes-enabled': {
    ...RULE_METADATA['security/admin-changes-enabled'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Set allowAdminChanges to false in production environments.',
  },
  'security/dev-mode-enabled-in-production': {
    ...RULE_METADATA['security/dev-mode-enabled-in-production'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Ensure DEV_MODE=false in production .env files.',
  },
  'security/debug-output-pattern': {
    ...RULE_METADATA['security/debug-output-pattern'],
    severity: 'high',
    category: 'security',
    examples: ['{{ dump(entry) }}', '<?php dd($variable); ?>'],
    fixGuidance: 'Remove dump(), dd(), and var_dump() calls before deploying to production.',
  },
  'security/twig-callable-injection': {
    ...RULE_METADATA['security/twig-callable-injection'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Replace string callables with arrow functions; if the line is unexpected, investigate the template for tampering.',
  },
  'security/open-redirect': {
    ...RULE_METADATA['security/open-redirect'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Redirect only to relative paths or allowlisted hosts.',
  },
  'security/raw-sql-in-template': {
    ...RULE_METADATA['security/raw-sql-in-template'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Use element queries or craft.query() with bound parameters.',
  },
  'security/security-key-committed': {
    ...RULE_METADATA['security/security-key-committed'],
    severity: 'critical',
    category: 'security',
    fixGuidance: 'Rotate the key on every environment (php craft setup/security-key), then untrack the env file and add it to .gitignore.',
  },
  'security/security-key-in-git-history': {
    ...RULE_METADATA['security/security-key-in-git-history'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Rotate the key on every environment (php craft setup/security-key).',
  },
  'security/security-key-reused': {
    ...RULE_METADATA['security/security-key-reused'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Generate a separate key per environment (php craft setup/security-key).',
  },
  'security/hardcoded-security-key': {
    ...RULE_METADATA['security/hardcoded-security-key'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Move security key to environment variable: "securityKey" => App::env("CRAFT_SECURITY_KEY")',
  },
  'security/csrf-disabled': {
    ...RULE_METADATA['security/csrf-disabled'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Remove or set enableCsrfProtection to true.',
  },
  'security/dangerous-file-extensions': {
    ...RULE_METADATA['security/dangerous-file-extensions'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Remove dangerous extensions (php, phar, sh, exe) from extraAllowedFileExtensions.',
  },
  'security/file-scan-truncated': {
    ...RULE_METADATA['security/file-scan-truncated'],
    severity: 'info',
    category: 'security',
    fixGuidance: 'Increase --security-file-limit if you want to scan more files.',
  },
  'security/known-cve': {
    ...RULE_METADATA['security/known-cve'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Update Craft CMS to a patched version: composer update craftcms/cms',
  },
  'security/plugin-cve': {
    ...RULE_METADATA['security/plugin-cve'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Update the plugin to the fixed version named in the finding: composer update <vendor/plugin>',
  },
  'security/dependency-cve': {
    ...RULE_METADATA['security/dependency-cve'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Update the library to the fixed version named in the finding: composer update <vendor/package> --with-dependencies',
  },
  'security/allow-updates-enabled': {
    ...RULE_METADATA['security/allow-updates-enabled'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Set allowUpdates to false in production to prevent control panel updates.',
  },
  'security/template-caching-disabled': {
    ...RULE_METADATA['security/template-caching-disabled'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Enable template caching in production for better performance.',
  },
  'security/test-email-configured': {
    ...RULE_METADATA['security/test-email-configured'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Remove testToEmailAddress setting in production.',
  },
  'security/powered-by-header': {
    ...RULE_METADATA['security/powered-by-header'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Set sendPoweredByHeader to false to reduce information disclosure.',
  },
  'security/default-cp-trigger': {
    ...RULE_METADATA['security/default-cp-trigger'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Change cpTrigger to a non-default value like "cms" or "backend".',
  },
  'security/insecure-site-url': {
    ...RULE_METADATA['security/insecure-site-url'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Update site URL to use HTTPS.',
  },
  'security/missing-hsts': {
    ...RULE_METADATA['security/missing-hsts'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Add Strict-Transport-Security header with max-age of at least 31536000.',
  },
  'security/missing-x-content-type-options': {
    ...RULE_METADATA['security/missing-x-content-type-options'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Add X-Content-Type-Options: nosniff header.',
  },
  'security/missing-x-frame-options': {
    ...RULE_METADATA['security/missing-x-frame-options'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Add X-Frame-Options: DENY or SAMEORIGIN header.',
  },
  'security/missing-csp': {
    ...RULE_METADATA['security/missing-csp'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Add Content-Security-Policy header. Use --generate-csp for recommendations.',
  },
  'security/missing-referrer-policy': {
    ...RULE_METADATA['security/missing-referrer-policy'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Add Referrer-Policy: strict-origin-when-cross-origin header.',
  },
  'security/missing-permissions-policy': {
    ...RULE_METADATA['security/missing-permissions-policy'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Add Permissions-Policy header to restrict browser features.',
  },
  'security/server-header-exposed': {
    ...RULE_METADATA['security/server-header-exposed'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Configure web server to remove or obscure Server header.',
  },
  'security/x-powered-by-exposed': {
    ...RULE_METADATA['security/x-powered-by-exposed'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Configure web server to remove X-Powered-By header.',
  },
  'security/http-header-check-failed': {
    ...RULE_METADATA['security/http-header-check-failed'],
    severity: 'info',
    category: 'security',
    fixGuidance: 'Ensure the site URL is accessible and try again.',
  },
  'security/world-readable-config': {
    ...RULE_METADATA['security/world-readable-config'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Set file permissions to 640 or more restrictive.',
  },
  'security/sensitive-file-in-webroot': {
    ...RULE_METADATA['security/sensitive-file-in-webroot'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Move sensitive files outside web root or deny access via web server config.',
  },
  'security/world-readable-storage': {
    ...RULE_METADATA['security/world-readable-storage'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Set storage directory permissions to 750 or more restrictive.',
  },
  'security/cors-wildcard-origin': {
    ...RULE_METADATA['security/cors-wildcard-origin'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Restrict Access-Control-Allow-Origin to specific trusted domains.',
  },
  'security/cors-credentials-wildcard': {
    ...RULE_METADATA['security/cors-credentials-wildcard'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Never allow credentials with wildcard CORS origin.',
  },
  'security/deprecated-x-xss-protection': {
    ...RULE_METADATA['security/deprecated-x-xss-protection'],
    severity: 'info',
    category: 'security',
    fixGuidance: 'Remove X-XSS-Protection header; use CSP instead.',
  },
  'security/hsts-preload-not-eligible': {
    ...RULE_METADATA['security/hsts-preload-not-eligible'],
    severity: 'info',
    category: 'security',
    fixGuidance: 'Add includeSubDomains and preload directives to HSTS header.',
  },
  'security/csp-report-only-mode': {
    ...RULE_METADATA['security/csp-report-only-mode'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Add an enforcing Content-Security-Policy alongside Report-Only.',
  },

  // System rules
  'system/composer-missing': {
    ...RULE_METADATA['system/composer-missing'],
    severity: 'high',
    category: 'system',
    fixGuidance: 'Ensure composer.json exists in project root.',
  },
  'system/craft-not-detected': {
    ...RULE_METADATA['system/craft-not-detected'],
    severity: 'high',
    category: 'system',
    fixGuidance: 'Add craftcms/cms to composer.json requirements.',
  },
  'system/craft-version-legacy': {
    ...RULE_METADATA['system/craft-version-legacy'],
    severity: 'medium',
    category: 'system',
    fixGuidance: 'Plan migration to Craft 4 or 5.',
  },
  'system/craft-eol': {
    ...RULE_METADATA['system/craft-eol'],
    severity: 'high',
    category: 'system',
    fixGuidance: 'Upgrade to Craft 5: https://craftcms.com/docs/5.x/upgrade',
  },
  'system/php-platform-eol': {
    ...RULE_METADATA['system/php-platform-eol'],
    severity: 'high',
    category: 'system',
    fixGuidance: 'Upgrade production PHP, then set config.platform.php to the new version.',
  },
  'system/php-platform-eol-soon': {
    ...RULE_METADATA['system/php-platform-eol-soon'],
    severity: 'medium',
    category: 'system',
    fixGuidance: 'Schedule the PHP upgrade before security support ends.',
  },
  'system/craft-major-upgrade-candidate': {
    ...RULE_METADATA['system/craft-major-upgrade-candidate'],
    severity: 'info',
    category: 'system',
    fixGuidance: 'Consider upgrading to Craft 5 for latest features.',
  },
  'system/php-version-old': {
    ...RULE_METADATA['system/php-version-old'],
    severity: 'medium',
    category: 'system',
    fixGuidance: 'Upgrade to a PHP version that still receives security fixes.',
  },
  'system/composer-tooling-missing': {
    ...RULE_METADATA['system/composer-tooling-missing'],
    severity: 'info',
    category: 'system',
    fixGuidance: 'Install Composer globally or ensure it is in PATH.',
  },
  'system/composer-validate-errors': {
    ...RULE_METADATA['system/composer-validate-errors'],
    severity: 'high',
    category: 'system',
    fixGuidance: 'Fix composer.json schema errors.',
  },
  'system/composer-validate-warnings': {
    ...RULE_METADATA['system/composer-validate-warnings'],
    severity: 'low',
    category: 'system',
    fixGuidance: 'Address composer.json warnings for cleaner configuration.',
  },
  'system/composer-audit-advisories': {
    ...RULE_METADATA['system/composer-audit-advisories'],
    severity: 'high',
    category: 'system',
    fixGuidance: 'Run composer update to get patched versions.',
  },
  'system/composer-audit-advisory': {
    ...RULE_METADATA['system/composer-audit-advisory'],
    severity: 'high',
    category: 'system',
    fixGuidance: 'Update the affected dependency to a patched version.',
  },
  'system/composer-audit-abandoned': {
    ...RULE_METADATA['system/composer-audit-abandoned'],
    severity: 'medium',
    category: 'system',
    fixGuidance: 'Replace abandoned packages with maintained alternatives.',
  },
  'system/composer-outdated-direct': {
    ...RULE_METADATA['system/composer-outdated-direct'],
    severity: 'low',
    category: 'system',
    fixGuidance: 'Run composer update to get latest versions.',
  },

  // Visual rules
  'visual/backstop-missing': {
    ...RULE_METADATA['visual/backstop-missing'],
    severity: 'info',
    category: 'visual',
    fixGuidance: 'Install BackstopJS: npm install -g backstopjs',
  },
  'visual/reference-missing': {
    ...RULE_METADATA['visual/reference-missing'],
    severity: 'info',
    category: 'visual',
    fixGuidance: 'Run backstop reference to create baseline images.',
  },
  'visual/regression-detected': {
    ...RULE_METADATA['visual/regression-detected'],
    severity: 'medium',
    category: 'visual',
    fixGuidance: 'Review visual diff and update reference if change is intentional.',
  },

  // Runtime rules
  'runtime/template-analyzer-failed': {
    ...RULE_METADATA['runtime/template-analyzer-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'runtime/system-analyzer-failed': {
    ...RULE_METADATA['runtime/system-analyzer-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'runtime/security-analyzer-failed': {
    ...RULE_METADATA['runtime/security-analyzer-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'runtime/visual-analyzer-failed': {
    ...RULE_METADATA['runtime/visual-analyzer-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'security/php-register-argc-argv': {
    ...RULE_METADATA['security/php-register-argc-argv'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Set register_argc_argv = Off for the web SAPI (php-fpm, mod_php).',
  },
  'security/php-display-errors': {
    ...RULE_METADATA['security/php-display-errors'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Set display_errors = Off in production and log errors instead.',
  },
  'security/php-expose-php': {
    ...RULE_METADATA['security/php-expose-php'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Set expose_php = Off.',
  },
  'security/php-allow-url-include': {
    ...RULE_METADATA['security/php-allow-url-include'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Set allow_url_include = Off.',
  },
  'security/php-dangerous-functions-unrestricted': {
    ...RULE_METADATA['security/php-dangerous-functions-unrestricted'],
    severity: 'info',
    category: 'security',
    fixGuidance: 'Disable the process functions your site does not need.',
  },
  'security/php-session-cookie-insecure': {
    ...RULE_METADATA['security/php-session-cookie-insecure'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Set session.cookie_secure = 1 and session.cookie_httponly = 1.',
  },
  'security/docker-runs-as-root': {
    ...RULE_METADATA['security/docker-runs-as-root'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Add USER www-data (or another unprivileged user) to the final stage.',
  },
  'security/docker-php-eol-image': {
    ...RULE_METADATA['security/docker-php-eol-image'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Move the base image to PHP 8.3 or newer.',
  },
  'security/ioc-known-malware': {
    ...RULE_METADATA['security/ioc-known-malware'],
    severity: 'critical',
    category: 'security',
    fixGuidance: 'Treat the server as compromised: isolate it, rebuild from a clean source, and rotate CRAFT_SECURITY_KEY, database and API credentials.',
  },
  'security/ioc-php-in-public-uploads': {
    ...RULE_METADATA['security/ioc-php-in-public-uploads'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Inspect the file, remove it if unknown, and block PHP execution in upload folders at the web server.',
  },
  'security/ioc-webshell-pattern': {
    ...RULE_METADATA['security/ioc-webshell-pattern'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Inspect the file. If it is not your code, treat the server as compromised.',
  },
  'security/ioc-twig-template-injection': {
    ...RULE_METADATA['security/ioc-twig-template-injection'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Remove the payload, find how it was written, and treat the server as compromised.',
  },
  'security/ioc-scan-truncated': {
    ...RULE_METADATA['security/ioc-scan-truncated'],
    severity: 'info',
    category: 'security',
    fixGuidance: 'Raise --file-limit to scan every file.',
  },
  'security/composer-allow-plugins-wildcard': {
    ...RULE_METADATA['security/composer-allow-plugins-wildcard'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'List each trusted plugin by name in config.allow-plugins.',
  },
  'security/composer-plugin-untrusted': {
    ...RULE_METADATA['security/composer-plugin-untrusted'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Confirm the plugin is needed and trusted, or remove it.',
  },
  'security/composer-audit-disabled': {
    ...RULE_METADATA['security/composer-audit-disabled'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Remove the audit overrides, or document why each ignored advisory does not apply.',
  },
  'security/composer-secure-http-disabled': {
    ...RULE_METADATA['security/composer-secure-http-disabled'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Use https:// repositories and remove secure-http: false.',
  },
  'security/composer-vcs-repository': {
    ...RULE_METADATA['security/composer-vcs-repository'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Prefer the Packagist release, or track advisories for this source by hand.',
  },
  'security/composer-no-audit-in-ci': {
    ...RULE_METADATA['security/composer-no-audit-in-ci'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Remove the flag so installs warn about known vulnerable packages.',
  },
  'security/composer-lock-missing': {
    ...RULE_METADATA['security/composer-lock-missing'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Commit composer.lock.',
  },
  'security/composer-minimum-stability-dev': {
    ...RULE_METADATA['security/composer-minimum-stability-dev'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Set prefer-stable: true or raise minimum-stability to stable.',
  },
  'security/exposed-env-file': {
    ...RULE_METADATA['security/exposed-env-file'],
    severity: 'critical',
    category: 'security',
    fixGuidance: 'Point the web root at web/, block dotfiles at the web server, then rotate every secret in .env.',
  },
  'security/exposed-git-directory': {
    ...RULE_METADATA['security/exposed-git-directory'],
    severity: 'critical',
    category: 'security',
    fixGuidance: 'Block /.git at the web server and rotate any secret ever committed.',
  },
  'security/exposed-composer-files': {
    ...RULE_METADATA['security/exposed-composer-files'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Point the web root at web/ so project files are not served.',
  },
  'security/exposed-storage': {
    ...RULE_METADATA['security/exposed-storage'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Point the web root at web/ and block storage/ at the web server.',
  },
  'security/directory-listing': {
    ...RULE_METADATA['security/directory-listing'],
    severity: 'low',
    category: 'security',
    fixGuidance: 'Turn off autoindex or Options +Indexes.',
  },
  'security/control-panel-public': {
    ...RULE_METADATA['security/control-panel-public'],
    severity: 'info',
    category: 'security',
    fixGuidance: 'Restrict the control panel by IP, or set a non-default cpTrigger.',
  },
  'security/nginx-vulnerable': {
    ...RULE_METADATA['security/nginx-vulnerable'],
    severity: 'critical',
    category: 'security',
    fixGuidance: 'Upgrade nginx to a fixed release (1.30.7 stable or 1.31.9 mainline for NGINX2Root), then restart it.',
  },
  'security/nginx-version-hidden': {
    ...RULE_METADATA['security/nginx-version-hidden'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Run "nginx -v" on the server and upgrade if the release is affected.',
  },
  'security/php-eol-live': {
    ...RULE_METADATA['security/php-eol-live'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Upgrade PHP to 8.3 or newer.',
  },
  'security/php-eol-soon': {
    ...RULE_METADATA['security/php-eol-soon'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Plan the PHP upgrade before security support ends.',
  },
  'security/xss-raw-output': {
    ...RULE_METADATA['security/xss-raw-output'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Remove |raw, or sanitize with |purify (HTML Purifier) when markup is required.',
  },
  'security/ssti-dynamic-include': {
    ...RULE_METADATA['security/ssti-dynamic-include'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Use literal template paths or check the value against an allowlist.',
  },
  'template/dump-call': {
    ...RULE_METADATA['template/dump-call'],
    severity: 'medium',
    category: 'template',
    fixGuidance: 'Remove dump() calls before deploying.',
  },
  'template/include-tag': {
    ...RULE_METADATA['template/include-tag'],
    severity: 'low',
    category: 'template',
    fixGuidance: 'Replace {% include \'x\' %} with {{ include(\'x\') }}.',
  },
  'template/any-status-query': {
    ...RULE_METADATA['template/any-status-query'],
    severity: 'low',
    category: 'template',
    fixGuidance: 'Remove .status(null) / .anyStatus() unless the template is restricted to signed-in editors.',
  },
  'runtime/plugin-security-failed': {
    ...RULE_METADATA['runtime/plugin-security-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'security/controller-anonymous-get-write': {
    ...RULE_METADATA['security/controller-anonymous-get-write'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Call $this->requirePostRequest() first in the action, validate input, and rate-limit anonymous writes.',
  },
  'security/controller-csrf-disabled': {
    ...RULE_METADATA['security/controller-csrf-disabled'],
    severity: 'medium',
    category: 'security',
    fixGuidance: "Keep CSRF validation on; for webhooks, disable it per action and verify the sender's signature.",
  },
  'security/php-sql-injection': {
    ...RULE_METADATA['security/php-sql-injection'],
    severity: 'high',
    category: 'security',
    fixGuidance: "Use hash conditions or bound parameters: where(['id' => $id]) or where('id = :id', [':id' => $id]).",
  },
  'security/controller-open-redirect': {
    ...RULE_METADATA['security/controller-open-redirect'],
    severity: 'medium',
    category: 'security',
    fixGuidance: "Use redirectToPostedUrl() with a hashed redirectInput(), or getValidatedBodyParam('redirect').",
  },
  'runtime/module-security-failed': {
    ...RULE_METADATA['runtime/module-security-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'security/mcp-public-unpublished-content': {
    ...RULE_METADATA['security/mcp-public-unpublished-content'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Turn off Allow Drafts, Allow Revisions and Allow Inactive Elements for the public MCP server.',
  },
  'security/mcp-public-user-data': {
    ...RULE_METADATA['security/mcp-public-user-data'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Remove user groups from the public MCP server unless every user field is meant to be public.',
  },
  'security/mcp-public-plugin-tools': {
    ...RULE_METADATA['security/mcp-public-plugin-tools'],
    severity: 'medium',
    category: 'security',
    fixGuidance: 'Confirm each plugin tool only returns public data, or remove it from the public server.',
  },
  'security/mcp-dangerous-tools': {
    ...RULE_METADATA['security/mcp-dangerous-tools'],
    severity: 'high',
    category: 'security',
    fixGuidance: 'Set enableDangerousTools only inside a development environment block.',
  },
  'system/craft-prerelease': {
    ...RULE_METADATA['system/craft-prerelease'],
    severity: 'medium',
    category: 'system',
    fixGuidance: 'Run a stable Craft release in production; pre-releases do not get security advisories or a support window.',
  },
  'runtime/mcp-exposure-failed': {
    ...RULE_METADATA['runtime/mcp-exposure-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'security/cache-user-specific': {
    ...RULE_METADATA['security/cache-user-specific'],
    severity: 'high',
    category: 'security',
    examples: ['{% cache %}{{ currentUser.email }}{% endcache %}', '{% cache %}<form method="post">{{ csrfInput() }}</form>{% endcache %}'],
    fixGuidance: 'Move per-visitor output out of the cache block, or add "unless currentUser" to the cache tag.',
  },
  'runtime/php-hardening-failed': {
    ...RULE_METADATA['runtime/php-hardening-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'runtime/composer-supply-chain-failed': {
    ...RULE_METADATA['runtime/composer-supply-chain-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'runtime/exposure-probes-failed': {
    ...RULE_METADATA['runtime/exposure-probes-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
  'runtime/craft5-migration-failed': {
    ...RULE_METADATA['runtime/craft5-migration-failed'],
    severity: 'high',
    category: 'runtime',
    fixGuidance: 'Check error details and fix analyzer configuration.',
  },
};

/**
 * Get extended rule metadata with severity and category.
 */
export function getExtendedRuleMetadata(ruleId: string): ExtendedRuleMetadata | undefined {
  return EXTENDED_RULE_METADATA[ruleId];
}

/**
 * Get all rule IDs.
 */
export function getAllRuleIds(): string[] {
  return Object.keys(EXTENDED_RULE_METADATA);
}

/**
 * Get all rules as an array of extended metadata with rule IDs.
 */
export function getAllRules(): Array<ExtendedRuleMetadata & { ruleId: string }> {
  return Object.entries(EXTENDED_RULE_METADATA).map(([ruleId, meta]) => ({
    ruleId,
    ...meta,
  }));
}

/**
 * Filter rules by category and/or severity.
 */
export function filterRules(options: {
  category?: RuleCategory;
  severity?: Severity;
}): Array<ExtendedRuleMetadata & { ruleId: string }> {
  return getAllRules().filter((rule) => {
    if (options.category && rule.category !== options.category) return false;
    if (options.severity && rule.severity !== options.severity) return false;
    return true;
  });
}

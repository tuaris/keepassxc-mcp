#!/usr/bin/env php
<?php
/**
 * KeePassXC MCP Server - PHAR Builder
 *
 * Builds a self-contained .phar archive for distribution.
 *
 * Usage: php -d phar.readonly=0 bin/build-phar.php
 *
 * @package    KeePassXCMcp
 * @author     Daniel Morante
 * @copyright  2026 Daniel Morante
 * @license    BSD-2-Clause
 */

if (ini_get('phar.readonly')) {
	fwrite(STDERR, "Error: phar.readonly must be disabled. Run with:\n");
	fwrite(STDERR, "  php -d phar.readonly=0 bin/build-phar.php\n");
	exit(1);
}

$baseDir = dirname(__DIR__);
$pharName = 'keepassxc-mcp.phar';
$pharPath = $baseDir . '/' . $pharName;
$entryPoint = 'bin/keepassxc-mcp';

$includeDirs = ['system', 'includes', 'classes', 'libraries', 'tools'];
$extraFiles = [
	'config/instructions.txt',
	'config/settings.ini.sample',
	'config/local.conf.php.sample',
];

if (file_exists($pharPath)) {
	unlink($pharPath);
}

echo "Building {$pharName}...\n";

$phar = new Phar($pharPath);
$phar->startBuffering();

$fileCount = 0;
foreach ($includeDirs as $dir) {
	$fullDir = $baseDir . '/' . $dir;
	if (!is_dir($fullDir)) {
		continue;
	}
	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator($fullDir, FilesystemIterator::SKIP_DOTS)
	);
	foreach ($iterator as $file) {
		if (!$file->isFile()) {
			continue;
		}
		$extension = $file->getExtension();
		if (!in_array($extension, ['php', 'inc', 'txt'], true)) {
			continue;
		}
		$localPath = $dir . '/' . $iterator->getSubPathname();
		$phar->addFile($file->getPathname(), $localPath);
		$fileCount++;
	}
}

// Add entry point with the shebang stripped so require_once emits nothing.
$entrySource = file_get_contents($baseDir . '/' . $entryPoint);
if ($entrySource === false) {
	fwrite(STDERR, "Error: entry point not found: {$entryPoint}\n");
	exit(1);
}
if (str_starts_with($entrySource, '#!')) {
	$entrySource = substr($entrySource, strpos($entrySource, "\n") + 1);
}
$phar->addFromString($entryPoint, $entrySource);
$fileCount++;

foreach ($extraFiles as $file) {
	$fullPath = $baseDir . '/' . $file;
	if (!file_exists($fullPath)) {
		fwrite(STDERR, "Error: extra file not found: {$file}\n");
		exit(1);
	}
	$phar->addFile($fullPath, $file);
	$fileCount++;
}

$appConf = file_get_contents($baseDir . '/system/app.conf.php');
preg_match("/define\\('APPLICATION_VERSION',\\s*'([^']+)'\\)/", (string)$appConf, $versionMatch);
$version = $versionMatch[1] ?? 'unknown';

$stub = <<<STUB
#!/usr/bin/env php
<?php
Phar::mapPhar('{$pharName}');
require 'phar://{$pharName}/{$entryPoint}';
__HALT_COMPILER();
STUB;

$phar->setStub($stub);
$phar->stopBuffering();
chmod($pharPath, 0755);

$sizeKb = round(filesize($pharPath) / 1024, 1);
echo "Built: {$pharPath} ({$sizeKb} KB, {$fileCount} files)\n";
echo "Version: {$version}\n";
echo "Test: php {$pharName} --version\n";

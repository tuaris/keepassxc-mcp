#!/usr/bin/env php
<?php
/**
 * KeePassXC MCP Server - PHAR Packaging Smoke Test
 *
 * Runs the built PHAR from a clean working directory and a clean external
 * config directory with only environment variables. Verifies:
 *   - initialize and tools/list succeed
 *   - environment configuration (socket + identity path) reaches the client
 *   - first use associates once and saves the identity
 *   - a second PHAR process reuses the identity and never associates again
 *
 * No live KeePassXC instance is required; a fake server handles the protocol.
 *
 * Usage: php tests/phar-smoke.php [path/to/keepassxc-mcp.phar]
 */

$pharPath = $argv[1] ?? dirname(__DIR__) . '/keepassxc-mcp.phar';

if (!is_file($pharPath)) {
	fwrite(STDERR, "FAIL: phar not found: {$pharPath}\n");
	fwrite(STDERR, "Build it first: php -d phar.readonly=0 bin/build-phar.php\n");
	exit(1);
}
$pharPath = realpath($pharPath);

require_once dirname(__DIR__) . '/system/bootstrap.inc.php';
require_once __DIR__ . '/lib/FakeKeePassXC.php';

$failures = 0;

function check(string $label, bool $ok, string $detail = ''): void
{
	global $failures;
	if ($ok) {
		echo "PASS  {$label}\n";
		return;
	}
	$failures++;
	echo "FAIL  {$label}" . ($detail !== '' ? ": {$detail}" : '') . "\n";
}

function removeTree(string $dir): void
{
	if (!is_dir($dir)) {
		return;
	}
	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::CHILD_FIRST
	);
	foreach ($iterator as $item) {
		if ($item->isDir()) {
			@rmdir($item->getPathname());
		} else {
			@unlink($item->getPathname());
		}
	}
	@rmdir($dir);
}

/**
 * Run one MCP session against the PHAR and return the response results.
 *
 * @param array<string,string> $env
 * @param array<int,array{0:string,1:array<string,mixed>}> $calls
 * @return array{responses:array<string,array<string,mixed>>,exit:int,stderr:string}
 */
function runSession(string $pharPath, string $cwd, array $env, array $calls): array
{
	$stderrPath = $cwd . '/stderr-' . bin2hex(random_bytes(3)) . '.log';
	$descriptors = [
		0 => ['pipe', 'r'],
		1 => ['pipe', 'w'],
		2 => ['file', $stderrPath, 'w'],
	];
	$process = proc_open([PHP_BINARY, $pharPath], $descriptors, $pipes, $cwd, $env);
	if (!is_resource($process)) {
		throw new RuntimeException('Failed to start PHAR process');
	}
	$stdin = $pipes[0];
	$stdout = $pipes[1];
	stream_set_blocking($stdout, true);

	$send = static function (string $method, array $params = [], ?int $id = null) use ($stdin): int {
		$request = ['jsonrpc' => '2.0', 'method' => $method];
		if ($id !== null) {
			$request['id'] = $id;
		}
		if ($params !== []) {
			$request['params'] = $params;
		}
		fwrite($stdin, json_encode($request, JSON_UNESCAPED_SLASHES) . "\n");
		fflush($stdin);
		return (int)$id;
	};

	$readResponse = static function (int $wantId) use ($stdout): ?array {
		$deadline = microtime(true) + 15.0;
		while (microtime(true) < $deadline) {
			$remaining = max(0.0, $deadline - microtime(true));
			$read = [$stdout];
			$write = null;
			$except = null;
			$seconds = (int)floor($remaining);
			$microseconds = (int)floor(($remaining - $seconds) * 1000000);
			$ready = @stream_select($read, $write, $except, $seconds, $microseconds);
			if ($ready === false || $ready === 0) {
				return null;
			}
			$line = fgets($stdout);
			if ($line === false) {
				return null;
			}
			$message = json_decode(trim($line), true);
			if (is_array($message) && ($message['id'] ?? null) === $wantId) {
				return $message;
			}
		}
		return null;
	};

	$initId = 1;
	$send('initialize', [
		'protocolVersion' => '2025-11-25',
		'capabilities' => new stdClass(),
		'clientInfo' => ['name' => 'phar-smoke', 'version' => '1.0'],
	], $initId);
	$responses = [];
	$responses['initialize'] = $readResponse($initId) ?? [];
	$send('notifications/initialized');

	$nextId = 2;
	foreach ($calls as [$name, $arguments]) {
		$responses[$name] = [];
		if ($name === '__tools_list') {
			$send('tools/list', [], $nextId);
			$responses[$name] = $readResponse($nextId) ?? [];
			$nextId++;
			continue;
		}
		$send('tools/call', ['name' => $name, 'arguments' => $arguments], $nextId);
		$responses[$name] = $readResponse($nextId) ?? [];
		$nextId++;
	}

	fclose($stdin);
	fclose($stdout);
	$exit = proc_close($process);
	$stderr = is_file($stderrPath) ? (string)file_get_contents($stderrPath) : '';
	@unlink($stderrPath);

	return ['responses' => $responses, 'exit' => $exit, 'stderr' => $stderr];
}

function baseEnv(array $overrides): array
{
	$env = getenv();
	foreach ([
		'KEEPASSXC_HOST',
		'KEEPASSXC_PORT',
		'KEEPASSXC_SOCKET',
		'KEEPASSXC_IDENTITY',
		'KEEPASSXC_TIMEOUT',
		'KEEPASSXC_MCP_LOG',
		'KEEPASSXC_MCP_LOG_LEVEL',
		'KEEPASSXC_MCP_LOG_STDERR',
		'KEEPASSXC_MCP_IO_MODE',
		'ENCHILADA_CONF_DIR',
		'ENCHILADA_TEMP_DIR',
		'ENCHILADA_DEBUG_ENABLE',
	] as $key) {
		unset($env[$key]);
	}
	foreach ($overrides as $key => $value) {
		$env[$key] = $value;
	}
	return $env;
}

// 1. --version from a clean directory.
$cleanRoot = rtrim(defined('APPLICATION_TEMPDIR') ? APPLICATION_TEMPDIR : dirname(__DIR__) . '/temp/', '/\\')
	. '/t/p' . bin2hex(random_bytes(2));
mkdir($cleanRoot, 0700, true);
$confDir = $cleanRoot . '/conf';
mkdir($confDir, 0700);

$versionOut = [];
$versionCode = 0;
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($pharPath) . ' --version 2>&1', $versionOut, $versionCode);
check('--version exits 0', $versionCode === 0);
check('--version reports name and version', implode("\n", $versionOut) === APPLICATION_NAME . ' ' . APPLICATION_VERSION, implode("\n", $versionOut));

$server = new FakeKeePassXC(['associate_id' => 'phar-smoke', 'hash' => 'phar-hash']);
try {
	$env = baseEnv([
		'ENCHILADA_CONF_DIR' => $confDir,
		'KEEPASSXC_SOCKET' => $server->socketPath(),
		'KEEPASSXC_IDENTITY' => $server->identityPath(),
		'KEEPASSXC_TIMEOUT' => '3000',
	]);

	$session1 = runSession($pharPath, $cleanRoot, $env, [
		['__tools_list', []],
		['get_logins', ['url' => 'https://example.com']],
		['get_database_hash', []],
	]);

	$init = $session1['responses']['initialize'];
	check('initialize reports keepassxc-mcp', ($init['result']['serverInfo']['name'] ?? null) === 'keepassxc-mcp', json_encode($init));
	check('PHAR session 1 exits 0', $session1['exit'] === 0, "exit {$session1['exit']} stderr: {$session1['stderr']}");
	check('PHAR session 1 has no PHP errors', (bool)!preg_match('/Fatal error|Uncaught|PHP Warning|PHP Notice|PHP Deprecated/i', $session1['stderr']), $session1['stderr']);

	$tools = $session1['responses']['__tools_list']['result']['tools'] ?? [];
	check('tools/list returns 8 tools', count($tools) === 8, (string)count($tools));

	$getLogins = $session1['responses']['get_logins'];
	$text = $getLogins['result']['content'][0]['text'] ?? '';
	check('tools/call get_logins responds', $text !== '', json_encode($getLogins));
	check('get_logins returns credential', str_contains($text, 'Found 1 credential(s):') && str_contains($text, 'Login: alice'), $text);

	$hashText = $session1['responses']['get_database_hash']['result']['content'][0]['text'] ?? '';
	check('get_database_hash reaches fake KeePassXC via env socket', str_contains($hashText, 'Database hash: phar-hash'), $hashText);

	check('first use associates exactly once', $server->actionCount('associate') === 1, (string)$server->actionCount('associate'));
	check('first use saved identity file', is_file($server->identityPath()));
	$identityRaw = is_file($server->identityPath()) ? (string)file_get_contents($server->identityPath()) : '';

	$session2 = runSession($pharPath, $cleanRoot, $env, [
		['get_logins', ['url' => 'https://example.com']],
		['get_database_hash', []],
	]);
	check('PHAR session 2 exits 0', $session2['exit'] === 0, "exit {$session2['exit']} stderr: {$session2['stderr']}");
	$text2 = $session2['responses']['get_logins']['result']['content'][0]['text'] ?? '';
	check('second PHAR process reuses identity', str_contains($text2, 'Found 1 credential(s):'), $text2);
	check('associate was never called again', $server->actionCount('associate') === 1, (string)$server->actionCount('associate'));
	check('second process validated identity with test-associate', $server->actionCount('test-associate') === 1, (string)$server->actionCount('test-associate'));
	check('identity file unchanged', is_file($server->identityPath()) && file_get_contents($server->identityPath()) === $identityRaw);
	check('external config directory stayed empty', array_values(array_diff(scandir($confDir), ['.', '..'])) === []);
} finally {
	$server->stop();
	removeTree($cleanRoot);
}

echo $failures === 0 ? "PHAR SMOKE OK\n" : "{$failures} FAILURES\n";
exit($failures === 0 ? 0 : 1);

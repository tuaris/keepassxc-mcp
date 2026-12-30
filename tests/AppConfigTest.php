<?php

use PHPUnit\Framework\TestCase;
use Enchilada\Config\IniConfig;
use KeePassXCMcp\Config\AppConfig;

class AppConfigTest extends TestCase
{
	public function testDefaultsWithNullSettings(): void
	{
		$config = AppConfig::fromSettings(null);
		$this->assertNull($config->host);
		$this->assertSame(19455, $config->port);
		$this->assertNull($config->socketPath);
		$this->assertSame(30000, $config->timeoutMs);
		$this->assertSame(120000, $config->associateTimeoutMs);
		$this->assertSame(60000, $config->generateTimeoutMs);
		$this->assertNull($config->identityPath);
		$this->assertNull($config->logPath);
		$this->assertSame('debug', $config->logLevel);
		$this->assertFalse($config->logStderr);
		$this->assertNull($config->ioMode);
	}

	public function testReadsTypedIniValues(): void
	{
		$ini = IniConfig::fromString(<<<'INI'
[keepassxc]
host = 192.168.0.10
port = 20123
socket = /run/user/1000/kpxc_server
timeout = 45000
associate_timeout = 130000
generate_timeout = 70000
identity = /home/test/identity.json

[log]
file = /var/log/kpxc.log
level = INFO
stderr = true

[transport]
io_mode = reactor
INI);
		$config = AppConfig::fromSettings($ini);
		$this->assertSame('192.168.0.10', $config->host);
		$this->assertSame(20123, $config->port);
		$this->assertSame('/run/user/1000/kpxc_server', $config->socketPath);
		$this->assertSame(45000, $config->timeoutMs);
		$this->assertSame(130000, $config->associateTimeoutMs);
		$this->assertSame(70000, $config->generateTimeoutMs);
		$this->assertSame('/home/test/identity.json', $config->identityPath);
		$this->assertSame('/var/log/kpxc.log', $config->logPath);
		$this->assertSame('info', $config->logLevel);
		$this->assertTrue($config->logStderr);
		$this->assertSame('reactor', $config->ioMode);
	}

	public function testRangeValidationRejectsBadPort(): void
	{
		$ini = IniConfig::fromString("[keepassxc]\nport = 70000\n");
		$this->expectException(InvalidArgumentException::class);
		AppConfig::fromSettings($ini);
	}

	public function testInvalidLogLevelRejected(): void
	{
		$ini = IniConfig::fromString("[log]\nlevel = verbose\n");
		$this->expectException(InvalidArgumentException::class);
		AppConfig::fromSettings($ini);
	}

	public function testCliOverrides(): void
	{
		$ini = IniConfig::fromString("[log]\nlevel = info\n[transport]\nio_mode = auto\n");
		$config = AppConfig::fromSettings($ini, [
			'bin/keepassxc-mcp',
			'--log=/example/from-cli.log',
			'--log-level=ERROR',
			'--log-stderr=true',
			'--io-mode=blocking',
			'--identity=/example/id.json',
		]);
		$this->assertSame('/example/from-cli.log', $config->logPath);
		$this->assertSame('error', $config->logLevel);
		$this->assertTrue($config->logStderr);
		$this->assertSame('blocking', $config->ioMode);
		$this->assertSame('/example/id.json', $config->identityPath);
	}

	public function testCliInvalidIoModeRejected(): void
	{
		$this->expectException(InvalidArgumentException::class);
		AppConfig::fromSettings(null, ['bin/keepassxc-mcp', '--io-mode=invalid']);
	}

	public function testEnvOverlayWorksWithSpecialCharactersAndEnvWins(): void
	{
		$dir = $this->makeTempDir();
		try {
			$confDir = $dir . '/conf';
			mkdir($confDir, 0700);
			file_put_contents($confDir . '/settings.ini', <<<'INI'
[keepassxc]
socket = /from/file
port = 11111
identity = /from/file/id.json

[log]
file = /from/file/log.txt
level = error
stderr = false
INI);
			$specialSocket = $dir . '/weird; ! ( ) " | yes null/kpxc_server';
			$specialIdentity = $dir . '/id; ! ( ) " | yes null.json';
			$result = $this->runDumpConfig([
				'ENCHILADA_CONF_DIR' => $confDir,
				'KEEPASSXC_SOCKET' => $specialSocket,
				'KEEPASSXC_PORT' => '22222',
				'KEEPASSXC_IDENTITY' => $specialIdentity,
				'KEEPASSXC_MCP_LOG' => $dir . '/env;log.txt',
				'KEEPASSXC_MCP_LOG_LEVEL' => 'debug',
				'KEEPASSXC_MCP_LOG_STDERR' => '1',
				'KEEPASSXC_MCP_IO_MODE' => 'blocking',
			]);

			$this->assertSame($specialSocket, $result['socket']);
			$this->assertSame(22222, $result['port']);
			$this->assertSame($specialIdentity, $result['identity']);
			$this->assertSame($dir . '/env;log.txt', $result['log']);
			$this->assertSame('debug', $result['log_level']);
			$this->assertTrue($result['log_stderr']);
			$this->assertSame('blocking', $result['io_mode']);
			$this->assertFalse($result['overlay_leaked']);
		} finally {
			$this->removeTree($dir);
		}
	}

	public function testZeroConfWithOnlyEnvironment(): void
	{
		$dir = $this->makeTempDir();
		try {
			$confDir = $dir . '/empty-conf';
			mkdir($confDir, 0700);
			$socket = $dir . '/env.sock';
			$result = $this->runDumpConfig([
				'ENCHILADA_CONF_DIR' => $confDir,
				'KEEPASSXC_SOCKET' => $socket,
				'KEEPASSXC_HOST' => '',
			]);
			$this->assertNull($result['host']);
			$this->assertSame($socket, $result['socket']);
			$this->assertSame(19455, $result['port']);
			$this->assertSame([], array_values(array_diff(scandir($confDir), ['.', '..'])));
		} finally {
			$this->removeTree($dir);
		}
	}

	/**
	 * @param array<string,string> $envOverrides
	 * @return array<string,mixed>
	 */
	private function runDumpConfig(array $envOverrides): array
	{
		$fixture = __DIR__ . '/fixtures/dump-config.php';
		$env = getenv();
		foreach (array_keys($envOverrides) as $key) {
			unset($env[$key]);
		}
		foreach ($envOverrides as $key => $value) {
			$env[$key] = $value;
		}

		$descriptors = [
			0 => ['pipe', 'r'],
			1 => ['pipe', 'w'],
			2 => ['pipe', 'w'],
		];
		$process = proc_open([PHP_BINARY, $fixture], $descriptors, $pipes, dirname(__DIR__), $env);
		$this->assertIsResource($process);
		fclose($pipes[0]);
		$stdout = stream_get_contents($pipes[1]);
		$stderr = stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		$exitCode = proc_close($process);
		$this->assertSame(0, $exitCode, "dump-config failed: {$stderr}");
		$decoded = json_decode(trim((string)$stdout), true);
		$this->assertIsArray($decoded, "Unexpected output: {$stdout} {$stderr}");
		return $decoded;
	}

	private function makeTempDir(): string
	{
		$base = rtrim(defined('APPLICATION_TEMPDIR') ? APPLICATION_TEMPDIR : dirname(__DIR__) . '/temp/', '/\\') . '/t/';
		if (!is_dir($base)) {
			mkdir($base, 0700, true);
		}
		$dir = $base . 'c' . bin2hex(random_bytes(2));
		mkdir($dir, 0700);
		return $dir;
	}

	private function removeTree(string $dir): void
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
}

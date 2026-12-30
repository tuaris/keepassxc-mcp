<?php
/**
 * Test helper: starts and stops the fake KeePassXC server process.
 */

class FakeKeePassXC
{
	private string $dir;
	private string $socketPath;
	private string $configPath;
	private string $logPath;
	private string $stderrPath;
	/** @var resource|null */
	private $process = null;
	/** @var array<int,resource> */
	private array $pipes = [];

	/**
	 * @param array<string,mixed> $config
	 */
	public function __construct(array $config = [])
	{
		$base = defined('APPLICATION_TEMPDIR') ? APPLICATION_TEMPDIR : (dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'temp' . DIRECTORY_SEPARATOR);
		$shortRoot = rtrim($base, '/\\') . DIRECTORY_SEPARATOR . 't' . DIRECTORY_SEPARATOR;
		if (!is_dir($shortRoot)) {
			mkdir($shortRoot, 0700, true);
		}
		do {
			$this->dir = $shortRoot . bin2hex(random_bytes(2));
			$created = @mkdir($this->dir, 0700);
		} while (!$created);

		$this->socketPath = $this->dir . '/s.sock';
		$this->configPath = $this->dir . '/c.json';
		$this->logPath = $this->configPath . '.log';
		$this->stderrPath = $this->dir . '/e.log';

		$config['log_path'] = $this->logPath;
		file_put_contents($this->configPath, json_encode($config, JSON_UNESCAPED_SLASHES));

		$script = __DIR__ . '/../fixtures/fake-kpxc-server.php';
		$descriptors = [
			0 => ['pipe', 'r'],
			1 => ['file', $this->dir . '/o.log', 'w'],
			2 => ['file', $this->stderrPath, 'w'],
		];
		$this->process = proc_open([PHP_BINARY, $script, $this->socketPath, $this->configPath], $descriptors, $this->pipes);
		if (!is_resource($this->process)) {
			throw new RuntimeException('Failed to start fake KeePassXC server');
		}
		fclose($this->pipes[0]);

		$deadline = microtime(true) + 5.0;
		while (microtime(true) < $deadline) {
			if (file_exists($this->socketPath)) {
				return;
			}
			$status = proc_get_status($this->process);
			if (!$status['running']) {
				$stderr = @file_get_contents($this->stderrPath) ?: '';
				$this->cleanup();
				throw new RuntimeException('Fake KeePassXC server exited early: ' . trim($stderr));
			}
			usleep(20000);
		}

		$this->stop();
		throw new RuntimeException('Timed out waiting for fake KeePassXC socket');
	}

	public function socketPath(): string
	{
		return $this->socketPath;
	}

	public function identityPath(): string
	{
		return $this->dir . '/id.json';
	}

	public function dir(): string
	{
		return $this->dir;
	}

	/**
	 * @return string[]
	 */
	public function actions(): array
	{
		if (!is_file($this->logPath)) {
			return [];
		}
		$lines = file($this->logPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		if ($lines === false) {
			return [];
		}
		$actions = [];
		foreach ($lines as $line) {
			$entry = json_decode($line, true);
			if (is_array($entry) && isset($entry['action'])) {
				$actions[] = (string)$entry['action'];
			}
		}
		return $actions;
	}

	public function actionCount(string $action): int
	{
		$count = 0;
		foreach ($this->actions() as $candidate) {
			if ($candidate === $action) {
				$count++;
			}
		}
		return $count;
	}

	public function stop(): void
	{
		if (is_resource($this->process)) {
			$status = proc_get_status($this->process);
			if ($status['running']) {
				proc_terminate($this->process);
				$deadline = microtime(true) + 2.0;
				while (microtime(true) < $deadline) {
					$status = proc_get_status($this->process);
					if (!$status['running']) {
						break;
					}
					usleep(10000);
				}
				if ($status['running']) {
					proc_terminate($this->process, 9);
				}
			}
			proc_close($this->process);
			$this->process = null;
		}
		$this->cleanup();
	}

	public function __destruct()
	{
		$this->stop();
	}

	private function cleanup(): void
	{
		foreach ($this->pipes as $pipe) {
			if (is_resource($pipe)) {
				@fclose($pipe);
			}
		}
		$this->pipes = [];
		if (isset($this->socketPath)) {
			@unlink($this->socketPath);
		}
		if (is_dir($this->dir)) {
			foreach ((array)glob($this->dir . '/*') as $file) {
				if (file_exists($file) || is_link($file)) {
					@unlink($file);
				}
			}
			@rmdir($this->dir);
		}
	}
}

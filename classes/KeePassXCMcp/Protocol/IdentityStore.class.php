<?php
/**
 * KeePassXC MCP Server - persistent association identity storage.
 *
 * The default path matches the legacy Python server
 * (~/.local/share/keepassxc-mcp/identity.json) so existing associations
 * survive an upgrade without prompting again.
 *
 * An identity file that exists but cannot be parsed is an error, never
 * treated as "no identity": treating it as missing would trigger a new
 * association prompt.
 *
 * @package    KeePassXCMcp
 * @copyright  2026 Daniel Morante
 * @license    BSD-2-Clause
 */

namespace KeePassXCMcp\Protocol;

final class IdentityStore
{
	private string $path;

	public function __construct(?string $path = null)
	{
		$candidate = $path;
		if ($candidate === null || trim($candidate) === '') {
			$env = getenv('KEEPASSXC_IDENTITY');
			$candidate = ($env !== false && $env !== '') ? $env : self::defaultPath();
		}
		$this->path = self::expandHome($candidate);
	}

	public function path(): string
	{
		return $this->path;
	}

	public function exists(): bool
	{
		return file_exists($this->path);
	}

	public static function defaultPath(): string
	{
		return self::homeDir() . DIRECTORY_SEPARATOR
			. '.local' . DIRECTORY_SEPARATOR
			. 'share' . DIRECTORY_SEPARATOR
			. 'keepassxc-mcp' . DIRECTORY_SEPARATOR
			. 'identity.json';
	}

	/**
	 * Load the stored identity, or null when no identity file exists yet.
	 *
	 * @return array{id:string,idKey:string,secretKey?:string}|null
	 */
	public function load(): ?array
	{
		if (!file_exists($this->path)) {
			return null;
		}
		if (!is_file($this->path)) {
			throw new IdentityException("Identity path exists but is not a regular file: {$this->path}");
		}

		$raw = @file_get_contents($this->path);
		if ($raw === false) {
			throw new IdentityException("Unable to read identity file: {$this->path}");
		}

		$data = json_decode($raw, true);
		if (!is_array($data)) {
			throw new IdentityException(
				"Identity file is not valid JSON: {$this->path}. "
				. 'Refusing to create a new association automatically; fix or remove the file, '
				. 'or call the associate tool explicitly to replace it.'
			);
		}

		$id = $data['id'] ?? null;
		if (!is_string($id) || trim($id) === '') {
			throw new IdentityException("Identity file is missing a valid id: {$this->path}");
		}

		$idKey = $data['idKey'] ?? null;
		if (!is_string($idKey) || !self::isValidKey($idKey)) {
			throw new IdentityException("Identity file has an invalid idKey: {$this->path}");
		}

		$identity = ['id' => $id, 'idKey' => $idKey];

		$secretKey = $data['secretKey'] ?? null;
		if ($secretKey !== null) {
			if (!is_string($secretKey) || !self::isValidKey($secretKey)) {
				throw new IdentityException("Identity file has an invalid secretKey: {$this->path}");
			}
			$identity['secretKey'] = $secretKey;
		}

		return $identity;
	}

	/**
	 * Atomically write a new association identity with mode 0600.
	 *
	 * @param array{id:string,idKey:string,secretKey:string} $identity
	 */
	public function save(array $identity): void
	{
		$id = $identity['id'] ?? null;
		$idKey = $identity['idKey'] ?? null;
		$secretKey = $identity['secretKey'] ?? null;

		if (!is_string($id) || trim($id) === '') {
			throw new IdentityException('Refusing to save an identity without a valid id');
		}
		if (!is_string($idKey) || !self::isValidKey($idKey)) {
			throw new IdentityException('Refusing to save an identity with an invalid idKey');
		}
		if (!is_string($secretKey) || !self::isValidKey($secretKey)) {
			throw new IdentityException('Refusing to save an identity with an invalid secretKey');
		}

		$payload = [
			'id' => $id,
			'idKey' => $idKey,
			'secretKey' => $secretKey,
		];
		try {
			$json = json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
		} catch (\JsonException $e) {
			throw new IdentityException('Failed to encode identity: ' . $e->getMessage(), 0, $e);
		}

		$directory = dirname($this->path);
		if (!is_dir($directory)) {
			if (!@mkdir($directory, 0700, true)) {
				throw new IdentityException("Unable to create identity directory: {$directory}");
			}
			@chmod($directory, 0700);
		}

		$temporary = $this->path . '.tmp.' . bin2hex(random_bytes(6));
		$handle = @fopen($temporary, 'xb');
		if ($handle === false) {
			throw new IdentityException("Unable to create temporary identity file in: {$directory}");
		}
		@chmod($temporary, 0600);

		$ok = true;
		$length = strlen($json);
		$written = 0;
		while ($written < $length) {
			$count = @fwrite($handle, substr($json, $written));
			if ($count === false || $count === 0) {
				$ok = false;
				break;
			}
			$written += $count;
		}
		if ($ok && !@fflush($handle)) {
			$ok = false;
		}
		if ($ok && function_exists('fsync')) {
			@fsync($handle);
		}
		@fclose($handle);

		if (!$ok) {
			@unlink($temporary);
			throw new IdentityException("Unable to write identity file: {$this->path}");
		}

		if (!@rename($temporary, $this->path)) {
			if (PHP_OS_FAMILY === 'Windows' && is_file($this->path)) {
				@unlink($this->path);
				if (@rename($temporary, $this->path)) {
					@chmod($this->path, 0600);
					return;
				}
			}
			@unlink($temporary);
			throw new IdentityException("Unable to replace identity file: {$this->path}");
		}
		@chmod($this->path, 0600);
	}

	private static function isValidKey(string $encoded): bool
	{
		$decoded = base64_decode($encoded, true);
		return is_string($decoded) && strlen($decoded) === Crypto::KEY_BYTES;
	}

	private static function expandHome(string $path): string
	{
		if ($path === '~') {
			return self::homeDir();
		}
		if (str_starts_with($path, '~/') || str_starts_with($path, '~\\')) {
			return self::homeDir() . substr($path, 1);
		}
		return $path;
	}

	private static function homeDir(): string
	{
		if (PHP_OS_FAMILY === 'Windows') {
			$profile = getenv('USERPROFILE');
			if ($profile !== false && $profile !== '') {
				return rtrim($profile, '/\\');
			}
			$drive = getenv('HOMEDRIVE');
			$path = getenv('HOMEPATH');
			if ($drive !== false && $path !== false && $drive !== '' && $path !== '') {
				return rtrim($drive . $path, '/\\');
			}
		}

		$home = getenv('HOME');
		if ($home !== false && $home !== '') {
			return rtrim($home, '/\\');
		}

		if (function_exists('posix_getpwuid') && function_exists('posix_geteuid')) {
			$pw = @posix_getpwuid(posix_geteuid());
			if (is_array($pw) && !empty($pw['dir'])) {
				return rtrim($pw['dir'], '/\\');
			}
		}

		throw new IdentityException(
			'Unable to determine the home directory for the KeePassXC identity file; '
			. 'set KEEPASSXC_IDENTITY to an explicit path.'
		);
	}
}

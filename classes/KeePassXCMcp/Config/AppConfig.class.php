<?php
/**
 * KeePassXC MCP Server - typed application configuration.
 *
 * Reads [keepassxc], [log], and [transport] from Enchilada\Config\IniConfig
 * (including the environment overlay) and applies CLI flag overrides.
 *
 * @package    KeePassXCMcp
 * @copyright  2026 Daniel Morante
 * @license    BSD-2-Clause
 */

namespace KeePassXCMcp\Config;

use Enchilada\Config\IniConfig;

final class AppConfig
{
	public function __construct(
		public readonly ?string $host,
		public readonly int $port,
		public readonly ?string $socketPath,
		public readonly int $timeoutMs,
		public readonly int $associateTimeoutMs,
		public readonly int $generateTimeoutMs,
		public readonly ?string $identityPath,
		public readonly ?string $logPath,
		public readonly string $logLevel,
		public readonly bool $logStderr,
		public readonly ?string $ioMode
	) {
	}

	/**
	 * @param string[] $argv
	 */
	public static function fromSettings(?IniConfig $settings, array $argv = []): self
	{
		$host = self::nonEmpty($settings?->getString('keepassxc', 'host', null));
		$port = $settings
			? $settings->getInt('keepassxc', 'port', 19455, min: 1, max: 65535)
			: 19455;
		$socketPath = self::nonEmpty($settings?->getString('keepassxc', 'socket', null));
		$timeoutMs = $settings
			? $settings->getInt('keepassxc', 'timeout', 30000, min: 100, max: 3600000)
			: 30000;
		$associateTimeoutMs = $settings
			? $settings->getInt('keepassxc', 'associate_timeout', 120000, min: 1000, max: 3600000)
			: 120000;
		$generateTimeoutMs = $settings
			? $settings->getInt('keepassxc', 'generate_timeout', 60000, min: 1000, max: 3600000)
			: 60000;
		$identityPath = self::nonEmpty($settings?->getString('keepassxc', 'identity', null));
		$logPath = self::nonEmpty($settings?->getString('log', 'file', null));
		$logLevel = strtolower(trim($settings?->getString('log', 'level', 'debug') ?? 'debug'));
		$logStderr = $settings ? (bool)$settings->getBool('log', 'stderr', false) : false;
		$ioMode = self::nonEmpty($settings?->getString('transport', 'io_mode', null));

		foreach ($argv as $arg) {
			if (!is_string($arg)) {
				continue;
			}
			if (str_starts_with($arg, '--log=')) {
				$value = substr($arg, 6);
				$logPath = $value !== '' ? $value : null;
			} elseif (str_starts_with($arg, '--log-level=')) {
				$logLevel = strtolower(trim(substr($arg, 12)));
			} elseif ($arg === '--log-stderr') {
				$logStderr = true;
			} elseif (str_starts_with($arg, '--log-stderr=')) {
				$logStderr = self::parseBool(substr($arg, 13), '--log-stderr');
			} elseif (str_starts_with($arg, '--io-mode=')) {
				$ioMode = self::nonEmpty(substr($arg, 10));
			} elseif (str_starts_with($arg, '--identity=')) {
				$identityPath = self::nonEmpty(substr($arg, 11));
			}
		}

		if (!in_array($logLevel, ['debug', 'info', 'error'], true)) {
			throw new \InvalidArgumentException("Invalid log level '{$logLevel}'; expected debug, info, or error");
		}
		if ($ioMode !== null) {
			$ioMode = strtolower(trim($ioMode));
			if (!in_array($ioMode, ['auto', 'reactor', 'blocking'], true)) {
				throw new \InvalidArgumentException("Invalid I/O mode '{$ioMode}'; expected auto, reactor, or blocking");
			}
		}

		return new self(
			$host,
			$port,
			$socketPath,
			$timeoutMs,
			$associateTimeoutMs,
			$generateTimeoutMs,
			$identityPath,
			$logPath,
			$logLevel,
			$logStderr,
			$ioMode
		);
	}

	private static function nonEmpty(?string $value): ?string
	{
		return ($value !== null && trim($value) !== '') ? $value : null;
	}

	private static function parseBool(string $value, string $flag): bool
	{
		$normalized = strtolower(trim($value));
		return match ($normalized) {
			'1', 'true', 'yes', 'on' => true,
			'0', 'false', 'no', 'off' => false,
			default => throw new \InvalidArgumentException("Invalid boolean value '{$value}' for {$flag}"),
		};
	}
}

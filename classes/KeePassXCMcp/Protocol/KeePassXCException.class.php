<?php
/**
 * KeePassXC MCP Server - KeePassXC protocol exception.
 *
 * @package    KeePassXCMcp
 * @copyright  2026 Daniel Morante
 * @license    BSD-2-Clause
 */

namespace KeePassXCMcp\Protocol;

class KeePassXCException extends \RuntimeException
{
	private ?int $errorCode;
	private ?string $remoteError;

	public function __construct(string $message, ?int $errorCode = null, ?string $remoteError = null, ?\Throwable $previous = null)
	{
		parent::__construct($message, $errorCode ?? 0, $previous);
		$this->errorCode = $errorCode;
		$this->remoteError = $remoteError;
	}

	public function getErrorCode(): ?int
	{
		return $this->errorCode;
	}

	public function getRemoteError(): ?string
	{
		return $this->remoteError;
	}
}

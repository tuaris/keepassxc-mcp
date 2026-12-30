<?php
/**
 * KeePassXC MCP Server - newline-framed JSON socket transport.
 *
 * Connects to a Unix domain socket or TCP endpoint and exchanges JSON
 * objects. Reads accumulate bytes until a complete JSON object decodes,
 * with a hard deadline per response and a bounded message size.
 *
 * @package    KeePassXCMcp
 * @copyright  2026 Daniel Morante
 * @license    BSD-2-Clause
 */

namespace KeePassXCMcp\Protocol;

final class SocketTransport
{
	/** @var resource|null */
	private $stream = null;

	private int $maxMessageBytes;

	public function __construct(int $maxMessageBytes = 2 * 1024 * 1024)
	{
		$this->maxMessageBytes = $maxMessageBytes;
	}

	public function connect(string $uri, float $timeoutSeconds = 10.0): void
	{
		$this->close();

		$errno = 0;
		$errstr = '';
		$timeoutSeconds = max(0.1, $timeoutSeconds);
		$stream = @stream_socket_client($uri, $errno, $errstr, $timeoutSeconds, STREAM_CLIENT_CONNECT);
		if ($stream === false) {
			$reason = ($errstr !== '') ? $errstr : ("socket error {$errno}");
			throw new TransportException("Failed to connect to {$uri}: {$reason}");
		}

		stream_set_blocking($stream, true);
		$seconds = (int)floor($timeoutSeconds);
		$microseconds = (int)floor(($timeoutSeconds - $seconds) * 1000000);
		@stream_set_timeout($stream, $seconds, $microseconds);
		$this->stream = $stream;
	}

	public function isConnected(): bool
	{
		return is_resource($this->stream);
	}

	/**
	 * @param array<string,mixed> $message
	 */
	public function writeJson(array $message): void
	{
		if (!is_resource($this->stream)) {
			throw new TransportException('Not connected to KeePassXC');
		}

		try {
			$encoded = json_encode($message, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
		} catch (\JsonException $e) {
			throw new ProtocolException('Failed to encode request: ' . $e->getMessage(), 0, $e);
		}

		$this->write($encoded . "\n");
	}

	public function write(string $data): void
	{
		if (!is_resource($this->stream)) {
			throw new TransportException('Not connected to KeePassXC');
		}

		$total = strlen($data);
		$written = 0;
		while ($written < $total) {
			$chunk = substr($data, $written);
			$count = @fwrite($this->stream, $chunk);
			if ($count === false || $count === 0) {
				$meta = stream_get_meta_data($this->stream);
				$reason = !empty($meta['timed_out']) ? 'write timed out' : 'connection closed';
				$this->close();
				throw new TransportException("Failed to write to KeePassXC: {$reason}");
			}
			$written += $count;
		}
	}

	/**
	 * Read one JSON object response before the deadline.
	 *
	 * @return array<string,mixed>
	 */
	public function readJson(float $timeoutSeconds): array
	{
		if (!is_resource($this->stream)) {
			throw new TransportException('Not connected to KeePassXC');
		}

		$timeoutSeconds = max(0.1, $timeoutSeconds);
		$deadline = microtime(true) + $timeoutSeconds;
		$buffer = '';

		while (true) {
			$remaining = $deadline - microtime(true);
			if ($remaining <= 0) {
				$this->close();
				throw new TimeoutException('No response from KeePassXC within ' . self::formatSeconds($timeoutSeconds) . 's');
			}

			$seconds = (int)floor($remaining);
			$microseconds = (int)floor(($remaining - $seconds) * 1000000);
			if ($seconds === 0 && $microseconds === 0) {
				$microseconds = 1;
			}
			@stream_set_timeout($this->stream, $seconds, $microseconds);

			$chunk = @fread($this->stream, 65536);
			if ($chunk === false) {
				$meta = stream_get_meta_data($this->stream);
				$timedOut = !empty($meta['timed_out']);
				$this->close();
				if ($timedOut) {
					throw new TimeoutException('No response from KeePassXC within ' . self::formatSeconds($timeoutSeconds) . 's');
				}
				throw new TransportException('Failed to read from KeePassXC');
			}

			if ($chunk === '') {
				$meta = stream_get_meta_data($this->stream);
				if (!empty($meta['timed_out'])) {
					$this->close();
					throw new TimeoutException('No response from KeePassXC within ' . self::formatSeconds($timeoutSeconds) . 's');
				}
				if (feof($this->stream)) {
					$this->close();
					throw new TransportException('Connection closed by KeePassXC');
				}
				continue;
			}

			$buffer .= $chunk;
			if (strlen($buffer) > $this->maxMessageBytes) {
				$this->close();
				throw new ProtocolException('KeePassXC response exceeds maximum size');
			}

			$trimmed = trim($buffer);
			if ($trimmed === '') {
				continue;
			}

			$decoded = json_decode($trimmed, true);
			if (json_last_error() === JSON_ERROR_NONE) {
				if (!is_array($decoded)) {
					$this->close();
					throw new ProtocolException('KeePassXC returned a non-object JSON response');
				}
				return $decoded;
			}
		}
	}

	public function close(): void
	{
		if (is_resource($this->stream)) {
			@fclose($this->stream);
		}
		$this->stream = null;
	}

	private static function formatSeconds(float $seconds): string
	{
		$text = rtrim(rtrim(sprintf('%.3f', $seconds), '0'), '.');
		return $text === '' ? '0' : $text;
	}
}

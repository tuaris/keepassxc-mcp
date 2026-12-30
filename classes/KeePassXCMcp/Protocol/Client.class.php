<?php
/**
 * KeePassXC MCP Server - KeePassXC browser protocol client.
 *
 * Handles socket or TCP connection, NaCl box encryption, ephemeral session
 * keys, persistent association identity reuse, and all supported protocol
 * actions.
 *
 * Association policy: the identity file is authoritative. An identity is
 * created automatically only when no identity file exists. When an identity
 * file exists, the client only runs test-associate with it and never calls
 * associate automatically, even if the database is locked or the active
 * database does not recognize the key. Explicit associate calls are the only
 * way to replace an existing identity.
 *
 * @package    KeePassXCMcp
 * @copyright  2026 Daniel Morante
 * @license    BSD-2-Clause
 */

namespace KeePassXCMcp\Protocol;

use KeePassXCMcp\Config\AppConfig;

final class Client
{
	public const ERR_DATABASE_NOT_OPENED = 1;
	public const ERR_ACTION_CANCELLED_OR_DENIED = 6;
	public const ERR_ASSOCIATION_FAILED = 8;
	public const ERR_NO_LOGINS_FOUND = 15;

	private AppConfig $config;
	private IdentityStore $identityStore;
	private SocketTransport $transport;

	/** @var callable|null */
	private $logger;

	private ?string $sessionSecret = null;
	private ?string $sessionPublic = null;
	private string $clientId = '';
	private ?string $serverPublicKey = null;
	private bool $associated = false;

	/** @var array{id:string,idKey:string,secretKey?:string}|null */
	private ?array $identity = null;

	private ?string $resolvedUri = null;

	public function __construct(
		AppConfig $config,
		IdentityStore $identityStore,
		?SocketTransport $transport = null,
		?callable $logger = null
	) {
		$this->config = $config;
		$this->identityStore = $identityStore;
		$this->transport = $transport ?? new SocketTransport();
		$this->logger = $logger;
	}

	public function disconnect(): void
	{
		$this->transport->close();
		$this->sessionSecret = null;
		$this->sessionPublic = null;
		$this->clientId = '';
		$this->serverPublicKey = null;
		$this->associated = false;
		$this->identity = null;
	}

	public static function succeeded(array $response): bool
	{
		$value = $response['success'] ?? null;
		return $value === true || $value === 'true' || $value === 1 || $value === '1';
	}

	/**
	 * Retrieve credentials matching a URL.
	 *
	 * @return array<string,mixed>
	 */
	public function getLogins(string $url, ?string $submitUrl = null): array
	{
		return $this->callWithRecovery(function () use ($url, $submitUrl): array {
			$payload = [
				'url' => $url,
				'keys' => [[
					'id' => $this->identity['id'],
					'key' => $this->identity['idKey'],
				]],
			];
			if ($submitUrl !== null && $submitUrl !== '') {
				$payload['submitUrl'] = $submitUrl;
			}
			return $this->sendEncrypted('get-logins', $payload);
		}, true);
	}

	/**
	 * @return array<string,mixed>
	 */
	public function getTotp(string $uuid): array
	{
		return $this->callWithRecovery(
			fn(): array => $this->sendEncrypted('get-totp', ['uuid' => $uuid]),
			true
		);
	}

	/**
	 * @param array<string,string> $params
	 * @return array<string,mixed>
	 */
	public function setLogin(array $params): array
	{
		$hasUuid = isset($params['uuid']) && is_string($params['uuid']) && $params['uuid'] !== '';
		return $this->callWithRecovery(function () use ($params): array {
			$payload = $params;
			$payload['id'] = $this->identity['id'];
			return $this->sendEncrypted('set-login', $payload);
		}, $hasUuid);
	}

	/**
	 * Open KeePassXC's password generator and wait for the dialog.
	 *
	 * @return array<string,mixed>
	 */
	public function generatePassword(): array
	{
		$this->ensureKeys();
		$requestId = bin2hex(random_bytes(4));
		return $this->sendEncrypted('generate-password', [], $this->config->generateTimeoutMs, $requestId);
	}

	/**
	 * Lock the currently open database. Locking an already locked database
	 * is treated as success.
	 *
	 * @return array<string,mixed>
	 */
	public function lockDatabase(): array
	{
		try {
			$this->ensureKeys();
			return $this->sendEncrypted('lock-database', []);
		} catch (DatabaseNotOpenException $e) {
			return ['success' => 'true', 'locked' => true];
		}
	}

	/**
	 * @return array<string,mixed>
	 */
	public function getDatabaseGroups(): array
	{
		return $this->callWithRecovery(
			fn(): array => $this->sendEncrypted('get-database-groups', []),
			true
		);
	}

	/**
	 * @return array<string,mixed>
	 */
	public function getDatabaseHash(): array
	{
		return $this->callWithRecovery(
			fn(): array => $this->sendEncrypted('get-databasehash', []),
			true
		);
	}

	/**
	 * Explicitly create a new association with the currently open database.
	 *
	 * The existing identity file is replaced only after KeePassXC confirms
	 * the new association. A cancelled or failed attempt leaves it intact.
	 *
	 * @return array{id:string,idKey:string,secretKey:string}
	 */
	public function associate(): array
	{
		$this->ensureKeys();
		$this->log('Requesting new KeePassXC association');

		$identityKeyPair = Crypto::generateKeyPair();
		$result = $this->sendEncrypted('associate', [
			'key' => Crypto::encodeBase64($this->sessionPublic),
			'idKey' => Crypto::encodeBase64($identityKeyPair['public']),
		], $this->config->associateTimeoutMs);

		if (!self::succeeded($result)) {
			throw new KeePassXCException(
				'KeePassXC association failed. No new identity was saved; any existing identity file is unchanged.'
			);
		}

		$id = $result['id'] ?? null;
		if (!is_string($id) || trim($id) === '') {
			throw new ProtocolException('KeePassXC returned an association without a valid id');
		}

		$identity = [
			'id' => $id,
			'idKey' => Crypto::encodeBase64($identityKeyPair['public']),
			'secretKey' => Crypto::encodeBase64($identityKeyPair['secret']),
		];

		try {
			$this->identityStore->save($identity);
		} catch (IdentityException $e) {
			throw new IdentityException(
				'KeePassXC association succeeded but the identity could not be saved: ' . $e->getMessage(),
				0,
				$e
			);
		}

		$this->identity = $identity;
		$this->associated = true;
		$this->log('Associated as "' . $id . '" and saved identity to ' . $this->identityStore->path());
		return $identity;
	}

	/**
	 * Ensure the current connection has exchanged keys and validated the
	 * stored association with test-associate.
	 */
	private function ensureAssociated(): void
	{
		if ($this->associated && $this->transport->isConnected() && $this->identity !== null) {
			return;
		}

		// Load and validate before connecting so a corrupt identity file
		// fails fast without touching KeePassXC.
		$this->identity = $this->identityStore->load();
		$this->ensureKeys();

		if ($this->identity === null) {
			$this->log('No stored association identity; creating one');
			$this->associate();
			return;
		}

		$this->testAssociation();
	}

	private function testAssociation(): void
	{
		$result = $this->sendEncrypted('test-associate', [
			'id' => $this->identity['id'],
			'key' => $this->identity['idKey'],
		]);
		if (!self::succeeded($result)) {
			throw new AssociationFailedException($this->associationFailedMessage($this->identity['id']));
		}
		$this->associated = true;
		$this->log('Association "' . $this->identity['id'] . '" valid');
	}

	private function ensureKeys(): void
	{
		$this->connectIfNeeded();
		if ($this->serverPublicKey === null) {
			$this->exchangeKeys();
		}
	}

	private function connectIfNeeded(): void
	{
		if (
			$this->transport->isConnected()
			&& $this->sessionSecret !== null
			&& $this->sessionPublic !== null
			&& $this->clientId !== ''
		) {
			return;
		}

		$this->transport->close();
		$this->sessionSecret = null;
		$this->sessionPublic = null;
		$this->clientId = '';
		$this->serverPublicKey = null;
		$this->associated = false;

		$uri = $this->resolveUri();
		$connectTimeout = max(0.1, min(10.0, $this->config->timeoutMs / 1000));
		$this->log('Connecting to ' . $this->describeUri($uri));
		$this->transport->connect($uri, $connectTimeout);

		$keyPair = Crypto::generateKeyPair();
		$this->sessionSecret = $keyPair['secret'];
		$this->sessionPublic = $keyPair['public'];
		$this->clientId = Crypto::encodeBase64(random_bytes(24));
		$this->log('Connected to ' . $this->describeUri($uri));
	}

	private function exchangeKeys(): void
	{
		$nonce = Crypto::encodeBase64(random_bytes(Crypto::NONCE_BYTES));
		$request = [
			'action' => 'change-public-keys',
			'publicKey' => Crypto::encodeBase64($this->sessionPublic),
			'nonce' => $nonce,
			'clientID' => $this->clientId,
		];

		try {
			$this->transport->writeJson($request);
			$response = $this->readResponseFor('change-public-keys', $this->timeoutMs());
		} catch (TransportException|TimeoutException $e) {
			$this->disconnect();
			throw $e;
		}

		if (isset($response['error'])) {
			$this->throwForError($response, 'change-public-keys');
		}
		if (!self::succeeded($response)) {
			throw new ProtocolException('Key exchange failed');
		}

		$publicKeyEncoded = $response['publicKey'] ?? null;
		if (!is_string($publicKeyEncoded)) {
			throw new ProtocolException('Key exchange response is missing a public key');
		}
		$publicKey = Crypto::decodeBase64($publicKeyEncoded);
		if (strlen($publicKey) !== Crypto::KEY_BYTES) {
			throw new ProtocolException('Key exchange response has an invalid public key length');
		}

		$this->serverPublicKey = $publicKey;
		$this->log('Key exchange complete');
	}

	/**
	 * @param array<string,mixed> $payload
	 * @return array<string,mixed>
	 */
	private function sendEncrypted(
		string $action,
		array $payload = [],
		?int $timeoutMs = null,
		?string $requestId = null
	): array {
		$this->ensureKeys();

		if ($this->sessionSecret === null || $this->serverPublicKey === null) {
			throw new ProtocolException('Encryption keys are not ready');
		}

		$plaintextData = ['action' => $action];
		foreach ($payload as $key => $value) {
			$plaintextData[$key] = $value;
		}
		if ($requestId !== null) {
			$plaintextData['requestID'] = $requestId;
		}

		try {
			$plaintext = json_encode($plaintextData, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
		} catch (\JsonException $e) {
			throw new ProtocolException('Failed to encode request payload: ' . $e->getMessage(), 0, $e);
		}

		$nonce = random_bytes(Crypto::NONCE_BYTES);
		$ciphertext = Crypto::seal($plaintext, $nonce, $this->sessionSecret, $this->serverPublicKey);

		$envelope = [
			'action' => $action,
			'message' => Crypto::encodeBase64($ciphertext),
			'nonce' => Crypto::encodeBase64($nonce),
			'clientID' => $this->clientId,
		];
		if ($requestId !== null) {
			$envelope['requestID'] = $requestId;
		}

		$timeoutMs = $timeoutMs ?? $this->timeoutMs();
		try {
			$this->transport->writeJson($envelope);
			$response = $this->readResponseFor($action, $timeoutMs);
		} catch (TransportException|TimeoutException $e) {
			$this->disconnect();
			throw $e;
		}

		if (isset($response['error']) && !isset($response['message'])) {
			$this->throwForError($response, $action);
		}

		if (isset($response['message']) && isset($response['nonce'])) {
			if (!is_string($response['message']) || !is_string($response['nonce'])) {
				throw new ProtocolException('KeePassXC returned a malformed encrypted response');
			}
			$responseNonce = Crypto::decodeBase64($response['nonce']);
			$responseCiphertext = Crypto::decodeBase64($response['message']);
			$decrypted = Crypto::open(
				$responseCiphertext,
				$responseNonce,
				$this->sessionSecret,
				$this->serverPublicKey
			);
			$decoded = json_decode($decrypted, true);
			if (!is_array($decoded)) {
				throw new ProtocolException('KeePassXC returned an invalid decrypted response');
			}
			return $decoded;
		}

		return $response;
	}

	/**
	 * Read frames until the response for the requested action arrives.
	 *
	 * KeePassXC sends unsolicited database-locked/database-unlocked broadcasts
	 * to every connected socket, and generate-password first returns an empty
	 * {} acknowledgement before sending the real encrypted result from the
	 * dialog. Frames for other actions and empty placeholders are ignored.
	 *
	 * @return array<string,mixed>
	 */
	private function readResponseFor(string $action, int $timeoutMs): array
	{
		$timeoutMs = max(100, $timeoutMs);
		$deadline = microtime(true) + ($timeoutMs / 1000);

		while (true) {
			$remainingMs = (int)floor(($deadline - microtime(true)) * 1000);
			if ($remainingMs <= 0) {
				throw new TimeoutException('No response from KeePassXC within ' . self::formatSeconds($timeoutMs / 1000) . 's');
			}

			try {
				$frame = $this->transport->readJson($remainingMs / 1000);
			} catch (TimeoutException $e) {
				throw new TimeoutException('No response from KeePassXC within ' . self::formatSeconds($timeoutMs / 1000) . 's', 0, $e);
			}

			$frameAction = $frame['action'] ?? null;
			if ($frameAction === $action) {
				return $frame;
			}

			if ($frame === []) {
				$this->log("Ignoring empty KeePassXC frame while waiting for '{$action}'");
				continue;
			}

			if (is_string($frameAction) && $frameAction !== '') {
				$this->log("Ignoring KeePassXC message for '{$frameAction}' while waiting for '{$action}'");
				continue;
			}

			$this->log("Ignoring unrecognized KeePassXC frame while waiting for '{$action}'");
		}
	}

	private static function formatSeconds(float $seconds): string
	{
		$text = rtrim(rtrim(sprintf('%.3f', $seconds), '0'), '.');
		return $text === '' ? '0' : $text;
	}

	/**
	 * @param callable(): array<string,mixed> $operation
	 * @return array<string,mixed>
	 */
	private function callWithRecovery(callable $operation, bool $retryTransport): array
	{
		$transportRetried = false;
		$associationRetried = false;

		while (true) {
			try {
				$this->ensureAssociated();
				try {
					return $operation();
				} catch (AssociationFailedException $e) {
					if ($associationRetried || !$this->identityStore->exists()) {
						throw $e;
					}
					$associationRetried = true;
					$this->log('KeePassXC reported association failure; validating stored identity');
					$this->associated = false;
					continue;
				}
			} catch (TransportException $e) {
				if (!$retryTransport || $transportRetried || !$this->identityStore->exists()) {
					$this->disconnect();
					throw $e;
				}
				$transportRetried = true;
				$this->log('Connection lost (' . $e->getMessage() . '); reconnecting');
				$this->disconnect();
				continue;
			}
		}
	}

	/**
	 * @param array<string,mixed> $response
	 */
	private function throwForError(array $response, string $action): never
	{
		$errorCode = isset($response['errorCode']) ? (int)$response['errorCode'] : null;
		$remoteError = isset($response['error']) ? (string)$response['error'] : 'Unknown error';

		if ($errorCode === self::ERR_DATABASE_NOT_OPENED) {
			throw new DatabaseNotOpenException($this->databaseLockedMessage(), $errorCode, $remoteError);
		}

		if ($errorCode === self::ERR_ASSOCIATION_FAILED) {
			if ($action === 'associate') {
				throw new KeePassXCException(
					'KeePassXC association failed (' . $remoteError . '). '
					. 'No new identity was saved; any existing identity file is unchanged.',
					$errorCode,
					$remoteError
				);
			}
			$id = $this->identity['id'] ?? null;
			throw new AssociationFailedException($this->associationFailedMessage($id), $errorCode, $remoteError);
		}

		if ($action === 'associate' && $errorCode === self::ERR_ACTION_CANCELLED_OR_DENIED) {
			throw new AssociationCancelledException(
				'Association was cancelled or denied in KeePassXC. '
				. 'No new identity was saved; any existing identity file is unchanged.',
				$errorCode,
				$remoteError
			);
		}

		$message = "KeePassXC error: {$remoteError}";
		if ($errorCode !== null) {
			$message .= " (code: {$errorCode})";
		}
		throw new KeePassXCException($message, $errorCode, $remoteError);
	}

	private function databaseLockedMessage(): string
	{
		return 'KeePassXC database is locked or not open. Unlock the database and try again. '
			. 'No new association was requested; the stored association is unchanged.';
	}

	private function associationFailedMessage(?string $id): string
	{
		$label = ($id !== null && $id !== '') ? " \"{$id}\"" : '';
		return "Stored KeePassXC association{$label} is not recognized by the currently open database. "
			. 'The identity file was kept and no new association was requested. '
			. 'Ask the user to activate the associated database in KeePassXC and retry; '
			. 'only call the associate tool if the user explicitly requests a new association.';
	}

	private function timeoutMs(): int
	{
		return $this->config->timeoutMs;
	}

	private function resolveUri(): string
	{
		if ($this->resolvedUri !== null) {
			return $this->resolvedUri;
		}

		if ($this->config->host !== null) {
			$this->resolvedUri = 'tcp://' . $this->config->host . ':' . $this->config->port;
			$this->log("Target: TCP {$this->config->host}:{$this->config->port}");
			return $this->resolvedUri;
		}

		if ($this->config->socketPath !== null) {
			$socket = $this->config->socketPath;
			$this->resolvedUri = str_starts_with($socket, 'unix://') ? $socket : ('unix://' . $socket);
			$this->log("Target: socket {$socket}");
			return $this->resolvedUri;
		}

		$detected = SocketLocator::detect();
		if ($detected !== null) {
			$this->resolvedUri = 'unix://' . $detected;
			$this->log("Target: socket {$detected}");
			return $this->resolvedUri;
		}

		$this->resolvedUri = 'tcp://127.0.0.1:' . $this->config->port;
		$this->log("Target: TCP 127.0.0.1:{$this->config->port} (no socket found)");
		return $this->resolvedUri;
	}

	private function describeUri(string $uri): string
	{
		if (str_starts_with($uri, 'unix://')) {
			return 'socket ' . substr($uri, 7);
		}
		if (str_starts_with($uri, 'tcp://')) {
			return 'TCP ' . substr($uri, 6);
		}
		return $uri;
	}

	private function log(string $message): void
	{
		if ($this->logger !== null) {
			($this->logger)($message);
		}
	}
}

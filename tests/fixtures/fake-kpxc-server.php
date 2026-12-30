#!/usr/bin/env php
<?php
/**
 * Minimal fake KeePassXC browser integration server for tests.
 *
 * Usage: php fake-kpxc-server.php <socketPath> <configFile>
 *
 * Implements the newline-framed JSON protocol with NaCl box encryption.
 * Every received action is appended to <configFile>.log for assertions.
 */

if ($argc < 3) {
	fwrite(STDERR, "Usage: fake-kpxc-server.php <socketPath> <configFile>\n");
	exit(2);
}

$socketPath = $argv[1];
$configFile = $argv[2];

$configRaw = @file_get_contents($configFile);
$config = is_string($configRaw) ? json_decode($configRaw, true) : null;
if (!is_array($config)) {
	fwrite(STDERR, "Failed to read fake KeePassXC config: {$configFile}\n");
	exit(2);
}

$logPath = $config['log_path'] ?? ($configFile . '.log');
@unlink($logPath);
@unlink($socketPath);

$server = @stream_socket_server('unix://' . $socketPath, $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN);
if ($server === false) {
	fwrite(STDERR, "Failed to listen on {$socketPath}: {$errstr} ({$errno})\n");
	exit(1);
}
@chmod($socketPath, 0600);

$associations = $config['associations'] ?? [];
$databaseOpen = (bool)($config['database_open'] ?? true);
$droppedOnce = false;
$connectionNumber = 0;
$hash = (string)($config['hash'] ?? 'fake-database-hash');

$errorText = static function (int $code): string {
	return match ($code) {
		1 => 'Database not opened',
		3 => 'Client public key not received',
		4 => 'Cannot decrypt message',
		6 => 'Action cancelled or denied',
		8 => 'KeePassXC association failed, try again',
		12 => 'Incorrect action',
		14 => 'No URL provided',
		15 => 'No logins found',
		16 => 'No groups found',
		18 => 'No valid UUID provided',
		default => 'Unknown error',
	};
};

$writeLog = static function (array $entry) use ($logPath): void {
	@file_put_contents($logPath, json_encode($entry, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
};

$writeMessage = static function ($connection, array $message) use ($config): void {
	$action = is_string($message['action'] ?? null) ? $message['action'] : '';
	$prefix = '';
	$frames = $config['prepend_frames'][$action] ?? [];
	if (is_array($frames)) {
		foreach ($frames as $frame) {
			if (is_string($frame)) {
				$prefix .= $frame;
			}
		}
	}

	$encoded = json_encode($message, JSON_UNESCAPED_SLASHES);
	if ($encoded === false) {
		return;
	}
	$encoded .= "\n";

	if ($prefix !== '' && empty($config['coalesce_prepend'])) {
		@fwrite($connection, $prefix);
		$prefix = '';
	}
	$payload = $prefix . $encoded;
	if (!empty($config['fragment_responses']) && strlen($payload) > 2) {
		$split = (int)floor(strlen($payload) / 2);
		@fwrite($connection, substr($payload, 0, $split));
		usleep(20000);
		@fwrite($connection, substr($payload, $split));
		return;
	}
	@fwrite($connection, $payload);
};

$readMessage = static function ($connection): ?array {
	while (($line = fgets($connection)) !== false) {
		$trimmed = trim($line);
		if ($trimmed === '') {
			continue;
		}
		$decoded = json_decode($trimmed, true);
		if (is_array($decoded)) {
			return $decoded;
		}
	}
	return null;
};

$writeError = static function ($connection, string $action, int $code) use ($errorText, $writeMessage): void {
	$writeMessage($connection, [
		'action' => $action,
		'errorCode' => (string)$code,
		'error' => $errorText($code),
	]);
};

$writeEncrypted = static function ($connection, string $action, string $boxKeypair, string $nonce, array $params = []) use ($writeMessage): void {
	$responseNonce = $nonce;
	sodium_increment($responseNonce);

	$message = [
		'version' => '2.7.0',
		'success' => 'true',
		'nonce' => base64_encode($responseNonce),
	];
	foreach ($params as $key => $value) {
		$message[$key] = $value;
	}

	$plaintext = json_encode($message, JSON_UNESCAPED_SLASHES);
	$ciphertext = sodium_crypto_box((string)$plaintext, $responseNonce, $boxKeypair);
	$writeMessage($connection, [
		'action' => $action,
		'message' => base64_encode($ciphertext),
		'nonce' => base64_encode($responseNonce),
	]);
};

while (true) {
	$connection = @stream_socket_accept($server, -1);
	if ($connection === false) {
		continue;
	}
	$connectionNumber++;
	@stream_set_timeout($connection, 5);

	$clientPublicKey = null;
	$serverSecretKey = null;
	$associated = false;

	while (true) {
		$envelope = $readMessage($connection);
		if ($envelope === null) {
			break;
		}

		$action = (string)($envelope['action'] ?? '');
		$writeLog(['action' => $action, 'conn' => $connectionNumber]);

		if (($config['drop_once_action'] ?? null) === $action && !$droppedOnce) {
			$droppedOnce = true;
			break;
		}

		if (($config['hang_action'] ?? null) === $action) {
			usleep((int)($config['hang_microseconds'] ?? 1500000));
			break;
		}

		if ($action === 'change-public-keys') {
			$clientPublicRaw = base64_decode((string)($envelope['publicKey'] ?? ''), true);
			if ($clientPublicRaw === false || strlen($clientPublicRaw) !== 32) {
				$writeError($connection, $action, 3);
				continue;
			}
			$serverKeypair = sodium_crypto_box_keypair();
			$serverSecretKey = sodium_crypto_box_secretkey($serverKeypair);
			$clientPublicKey = $clientPublicRaw;

			$nonceRaw = base64_decode((string)($envelope['nonce'] ?? ''), true);
			if ($nonceRaw === false || strlen($nonceRaw) !== 24) {
				$nonceRaw = random_bytes(24);
			}
			sodium_increment($nonceRaw);

			$writeMessage($connection, [
				'action' => 'change-public-keys',
				'publicKey' => base64_encode(sodium_crypto_box_publickey($serverKeypair)),
				'nonce' => base64_encode($nonceRaw),
				'success' => 'true',
				'version' => '2.7.0',
			]);
			continue;
		}

		if (!$databaseOpen) {
			$writeError($connection, $action, 1);
			continue;
		}

		if ($serverSecretKey === null || $clientPublicKey === null) {
			$writeError($connection, $action, 3);
			continue;
		}

		$nonceRaw = base64_decode((string)($envelope['nonce'] ?? ''), true);
		$ciphertext = base64_decode((string)($envelope['message'] ?? ''), true);
		if ($nonceRaw === false || strlen($nonceRaw) !== 24 || $ciphertext === false) {
			$writeError($connection, $action, 4);
			continue;
		}

		$boxKeypair = sodium_crypto_box_keypair_from_secretkey_and_publickey($serverSecretKey, $clientPublicKey);
		$plaintext = sodium_crypto_box_open($ciphertext, $nonceRaw, $boxKeypair);
		if ($plaintext === false) {
			$writeError($connection, $action, 4);
			continue;
		}
		$request = json_decode($plaintext, true);
		if (!is_array($request)) {
			$writeError($connection, $action, 4);
			continue;
		}

		switch ($action) {
			case 'associate':
				if (($config['allow_associate'] ?? true) === false) {
					$writeError($connection, $action, 6);
					break;
				}
				$id = (string)($config['associate_id'] ?? 'testclient');
				$idKey = (string)($request['idKey'] ?? '');
				if ($idKey === '') {
					$writeError($connection, $action, 8);
					break;
				}
				$associations[$id] = $idKey;
				$associated = true;
				$writeEncrypted($connection, $action, $boxKeypair, $nonceRaw, [
					'id' => $id,
					'hash' => $hash,
				]);
				break;

			case 'test-associate':
				if (isset($config['test_associate_error_code'])) {
					$writeError($connection, $action, (int)$config['test_associate_error_code']);
					break;
				}
				$id = (string)($request['id'] ?? '');
				$key = (string)($request['key'] ?? '');
				if ($id === '' || $key === '' || !isset($associations[$id]) || $associations[$id] !== $key) {
					$writeError($connection, $action, 8);
					break;
				}
				$associated = true;
				$writeEncrypted($connection, $action, $boxKeypair, $nonceRaw, [
					'id' => $id,
					'hash' => $hash,
				]);
				break;

			case 'get-logins':
				if (!$associated) {
					$writeError($connection, $action, 8);
					break;
				}
				if (isset($config['get_logins_error_code'])) {
					$writeError($connection, $action, (int)$config['get_logins_error_code']);
					break;
				}
				if (!empty($config['get_logins_none'])) {
					$writeError($connection, $action, 15);
					break;
				}
				$entries = array_key_exists('get_logins_entries', $config)
					? $config['get_logins_entries']
					: [[
						'login' => 'alice',
						'name' => 'Example Login',
						'password' => 'secret-password',
						'uuid' => '11111111-1111-1111-1111-111111111111',
					]];
				$writeEncrypted($connection, $action, $boxKeypair, $nonceRaw, [
					'count' => count($entries),
					'entries' => $entries,
					'hash' => $hash,
					'id' => (string)($request['id'] ?? ''),
				]);
				break;

			case 'get-totp':
				if (!$associated) {
					$writeError($connection, $action, 8);
					break;
				}
				$writeEncrypted($connection, $action, $boxKeypair, $nonceRaw, [
					'totp' => (string)($config['totp'] ?? '123456'),
				]);
				break;

			case 'set-login':
				if (!$associated) {
					$writeError($connection, $action, 8);
					break;
				}
				$writeEncrypted($connection, $action, $boxKeypair, $nonceRaw, [
					'count' => null,
					'entries' => null,
					'error' => 'success',
					'hash' => $hash,
				]);
				break;

			case 'generate-password':
				if (isset($config['generate_password_error_code'])) {
					$writeError($connection, $action, (int)$config['generate_password_error_code']);
					break;
				}
				if (!empty($config['generate_password_async'])) {
					// KeePassXC acknowledges the request with {} and sends the real
					// encrypted result or cancellation error asynchronously.
					@fwrite($connection, "{}\n");
					usleep((int)($config['generate_password_delay_us'] ?? 50000));
					if (!empty($config['generate_password_async_cancel'])) {
						$writeError($connection, $action, 6);
						break;
					}
				}
				$writeEncrypted($connection, $action, $boxKeypair, $nonceRaw, [
					'password' => (string)($config['generate_password'] ?? 'fake-password'),
				]);
				break;

			case 'lock-database':
				$databaseOpen = false;
				$writeEncrypted($connection, $action, $boxKeypair, $nonceRaw, []);
				break;

			case 'get-database-groups':
				if (!$associated) {
					$writeError($connection, $action, 8);
					break;
				}
				if (isset($config['database_groups_json'])) {
					$groups = $config['database_groups_json'];
				} else {
					$groups = [
						'groups' => $config['database_groups'] ?? [[
							'name' => 'Root',
							'uuid' => 'root-uuid',
							'children' => [[
								'name' => 'KeePassXC-Browser Passwords',
								'uuid' => 'child-uuid',
								'children' => [],
							]],
						]],
					];
				}
				$params = ['groups' => $groups];
				if (empty($config['omit_default_group'])) {
					$params['defaultGroup'] = (string)($config['default_group'] ?? 'Root');
				}
				$writeEncrypted($connection, $action, $boxKeypair, $nonceRaw, $params);
				break;

			case 'get-databasehash':
				$writeEncrypted($connection, $action, $boxKeypair, $nonceRaw, [
					'hash' => $hash,
				]);
				break;

			default:
				$writeError($connection, $action, 12);
				break;
		}
	}

	@fclose($connection);
}

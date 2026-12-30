<?php

use PHPUnit\Framework\TestCase;
use KeePassXCMcp\Config\AppConfig;
use KeePassXCMcp\Protocol\AssociationCancelledException;
use KeePassXCMcp\Protocol\AssociationFailedException;
use KeePassXCMcp\Protocol\Client;
use KeePassXCMcp\Protocol\Crypto;
use KeePassXCMcp\Protocol\DatabaseNotOpenException;
use KeePassXCMcp\Protocol\IdentityException;
use KeePassXCMcp\Protocol\IdentityStore;
use KeePassXCMcp\Protocol\KeePassXCException;
use KeePassXCMcp\Protocol\TimeoutException;

require_once __DIR__ . '/lib/FakeKeePassXC.php';

class ClientTest extends TestCase
{
	private function config(FakeKeePassXC $server, int $timeoutMs = 2000): AppConfig
	{
		return new AppConfig(
			null,
			19455,
			$server->socketPath(),
			$timeoutMs,
			$timeoutMs,
			$timeoutMs,
			null,
			null,
			'debug',
			false,
			null
		);
	}

	private function makeClient(FakeKeePassXC $server, ?IdentityStore $store = null, int $timeoutMs = 2000): Client
	{
		$store = $store ?? new IdentityStore($server->identityPath());
		return new Client($this->config($server, $timeoutMs), $store);
	}

	private function newIdentity(string $id = 'keepassxc-mcp'): array
	{
		$keys = Crypto::generateKeyPair();
		return [
			'id' => $id,
			'idKey' => Crypto::encodeBase64($keys['public']),
			'secretKey' => Crypto::encodeBase64($keys['secret']),
		];
	}

	/**
	 * @return array{0:FakeKeePassXC,1:IdentityStore,2:array{id:string,idKey:string,secretKey:string}}
	 */
	private function startServerWithIdentity(array $config = [], ?array $identity = null): array
	{
		$identity = $identity ?? $this->newIdentity();
		if (!array_key_exists('associations', $config)) {
			$config['associations'] = [$identity['id'] => $identity['idKey']];
		}
		$server = new FakeKeePassXC($config);
		$store = new IdentityStore($server->identityPath());
		$store->save($identity);
		return [$server, $store, $identity];
	}

	public function testFirstUseAssociatesOnceAndReusesIdentityAcrossProcesses(): void
	{
		$server = new FakeKeePassXC(['associate_id' => 'keepassxc-mcp']);
		try {
			$store = new IdentityStore($server->identityPath());
			$client = $this->makeClient($server, $store);

			$result = $client->getLogins('https://example.com');
			$this->assertSame('alice', $result['entries'][0]['login']);
			$this->assertSame(1, $server->actionCount('associate'));
			$this->assertSame(1, $server->actionCount('get-logins'));
			$this->assertSame(0, $server->actionCount('test-associate'));

			$saved = $store->load();
			$this->assertSame('keepassxc-mcp', $saved['id']);
			$raw = file_get_contents($server->identityPath());

			// Same process/connection: associated state is cached, no second check.
			$client->getLogins('https://example.com');
			$this->assertSame(1, $server->actionCount('associate'));
			$this->assertSame(0, $server->actionCount('test-associate'));
			$this->assertSame(2, $server->actionCount('get-logins'));

			// New process (new client instance) reuses the saved identity.
			$client->disconnect();
			$client2 = $this->makeClient($server, $store);
			$client2->getLogins('https://example.com');
			$this->assertSame(1, $server->actionCount('associate'));
			$this->assertSame(1, $server->actionCount('test-associate'));
			$this->assertSame(3, $server->actionCount('get-logins'));
			$this->assertSame($raw, file_get_contents($server->identityPath()));
		} finally {
			$server->stop();
		}
	}

	public function testStoredIdentityNotRecognizedNeverReassociates(): void
	{
		$other = $this->newIdentity();
		[$server, $store, $identity] = $this->startServerWithIdentity([
			'associations' => ['keepassxc-mcp' => $other['idKey']],
			'allow_associate' => true,
		]);
		try {
			$raw = file_get_contents($server->identityPath());
			$client = $this->makeClient($server, $store);

			try {
				$client->getLogins('https://example.com');
				$this->fail('Expected AssociationFailedException');
			} catch (AssociationFailedException $e) {
				$this->assertStringContainsString('not recognized', $e->getMessage());
				$this->assertStringContainsString('no new association was requested', $e->getMessage());
			}
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame(1, $server->actionCount('test-associate'));
			$this->assertSame(0, $server->actionCount('get-logins'));
			$this->assertSame($raw, file_get_contents($server->identityPath()));
			$this->assertSame($identity, $store->load());

			// Retrying must still not prompt or call associate.
			try {
				$client->getLogins('https://example.com');
				$this->fail('Expected AssociationFailedException on retry');
			} catch (AssociationFailedException $e) {
				$this->assertStringContainsString('not recognized', $e->getMessage());
			}
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame($raw, file_get_contents($server->identityPath()));
		} finally {
			$server->stop();
		}
	}

	public function testDatabaseLockedNeverReassociates(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'database_open' => false,
			'allow_associate' => true,
		]);
		try {
			$raw = file_get_contents($server->identityPath());
			$client = $this->makeClient($server, $store);

			try {
				$client->getLogins('https://example.com');
				$this->fail('Expected DatabaseNotOpenException');
			} catch (DatabaseNotOpenException $e) {
				$this->assertStringContainsString('locked or not open', $e->getMessage());
				$this->assertStringContainsString('No new association was requested', $e->getMessage());
			}
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame(1, $server->actionCount('test-associate'));
			$this->assertSame($raw, file_get_contents($server->identityPath()));
		} finally {
			$server->stop();
		}
	}

	public function testCorruptIdentityFailsWithoutConnectingOrAssociating(): void
	{
		$server = new FakeKeePassXC(['allow_associate' => true]);
		try {
			file_put_contents($server->identityPath(), '{bad json');
			$client = $this->makeClient($server);

			try {
				$client->getLogins('https://example.com');
				$this->fail('Expected IdentityException');
			} catch (IdentityException $e) {
				$this->assertStringContainsString('not valid JSON', $e->getMessage());
			}
			$this->assertSame([], $server->actions());
			$this->assertSame('{bad json', file_get_contents($server->identityPath()));
		} finally {
			$server->stop();
		}
	}

	public function testTransientConnectionLossRetriesWithSameIdentityWithoutAssociating(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'drop_once_action' => 'get-logins',
		]);
		try {
			$raw = file_get_contents($server->identityPath());
			$client = $this->makeClient($server, $store);

			$result = $client->getLogins('https://example.com');
			$this->assertSame('alice', $result['entries'][0]['login']);
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame(2, $server->actionCount('test-associate'));
			$this->assertSame(2, $server->actionCount('get-logins'));
			$this->assertSame($raw, file_get_contents($server->identityPath()));
		} finally {
			$server->stop();
		}
	}

	public function testAssociationFailureFromActionRevalidatesWithoutAssociating(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'get_logins_error_code' => 8,
		]);
		try {
			$raw = file_get_contents($server->identityPath());
			$client = $this->makeClient($server, $store);

			try {
				$client->getLogins('https://example.com');
				$this->fail('Expected AssociationFailedException');
			} catch (AssociationFailedException $e) {
				$this->assertStringContainsString('not recognized', $e->getMessage());
			}
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame(2, $server->actionCount('test-associate'));
			$this->assertSame(2, $server->actionCount('get-logins'));
			$this->assertSame($raw, file_get_contents($server->identityPath()));
		} finally {
			$server->stop();
		}
	}

	public function testExplicitAssociateReplacesIdentityOnSuccess(): void
	{
		$server = new FakeKeePassXC(['associate_id' => 'new-connection']);
		try {
			$old = $this->newIdentity('old-connection');
			$store = new IdentityStore($server->identityPath());
			$store->save($old);
			$client = $this->makeClient($server, $store);

			$identity = $client->associate();
			$this->assertSame('new-connection', $identity['id']);
			$this->assertSame(1, $server->actionCount('associate'));
			$this->assertSame($identity, $store->load());

			$result = $client->getLogins('https://example.com');
			$this->assertSame('alice', $result['entries'][0]['login']);
			$this->assertSame(1, $server->actionCount('associate'));
		} finally {
			$server->stop();
		}
	}

	public function testExplicitAssociateCancelledKeepsExistingIdentity(): void
	{
		[$server, $store, $old] = $this->startServerWithIdentity(['allow_associate' => false]);
		try {
			$raw = file_get_contents($server->identityPath());
			$client = $this->makeClient($server, $store);

			try {
				$client->associate();
				$this->fail('Expected AssociationCancelledException');
			} catch (AssociationCancelledException $e) {
				$this->assertStringContainsString('cancelled', $e->getMessage());
				$this->assertStringContainsString('unchanged', $e->getMessage());
			}
			$this->assertSame(1, $server->actionCount('associate'));
			$this->assertSame($raw, file_get_contents($server->identityPath()));
			$this->assertSame($old, $store->load());
		} finally {
			$server->stop();
		}
	}

	public function testExplicitAssociateDatabaseLockedKeepsExistingIdentity(): void
	{
		[$server, $store, $old] = $this->startServerWithIdentity(['database_open' => false]);
		try {
			$raw = file_get_contents($server->identityPath());
			$client = $this->makeClient($server, $store);

			try {
				$client->associate();
				$this->fail('Expected DatabaseNotOpenException');
			} catch (DatabaseNotOpenException $e) {
				$this->assertStringContainsString('locked or not open', $e->getMessage());
			}
			$this->assertSame($raw, file_get_contents($server->identityPath()));
			$this->assertSame($old, $store->load());
		} finally {
			$server->stop();
		}
	}

	public function testGeneratePasswordDoesNotAssociate(): void
	{
		$server = new FakeKeePassXC(['generate_password' => 'pw-from-fake']);
		try {
			$client = $this->makeClient($server);
			$result = $client->generatePassword();
			$this->assertSame('pw-from-fake', $result['password']);
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame(1, $server->actionCount('generate-password'));
			$this->assertFileDoesNotExist($server->identityPath());
		} finally {
			$server->stop();
		}
	}

	public function testLockDatabaseAlreadyLockedSucceedsWithoutAssociation(): void
	{
		$server = new FakeKeePassXC(['database_open' => false]);
		try {
			$client = $this->makeClient($server);
			$result = $client->lockDatabase();
			$this->assertSame('true', $result['success']);
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame(1, $server->actionCount('lock-database'));
			$this->assertFileDoesNotExist($server->identityPath());
		} finally {
			$server->stop();
		}
	}

	public function testLockDatabaseOpenSendsEncryptedCommandWithoutAssociation(): void
	{
		$server = new FakeKeePassXC();
		try {
			$client = $this->makeClient($server);
			$result = $client->lockDatabase();
			$this->assertSame('true', $result['success']);
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame(1, $server->actionCount('lock-database'));
			$this->assertFileDoesNotExist($server->identityPath());
		} finally {
			$server->stop();
		}
	}

	public function testGetLoginsNoneMapsToErrorCode15(): void
	{
		[$server, $store] = $this->startServerWithIdentity(['get_logins_none' => true]);
		try {
			$client = $this->makeClient($server, $store);
			try {
				$client->getLogins('https://example.com');
				$this->fail('Expected KeePassXCException');
			} catch (KeePassXCException $e) {
				$this->assertSame(15, $e->getErrorCode());
				$this->assertStringContainsString('No logins found', $e->getMessage());
			}
			$this->assertSame(0, $server->actionCount('associate'));
		} finally {
			$server->stop();
		}
	}

	public function testResponseTimeoutThrowsAndDoesNotAssociate(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'hang_action' => 'get-logins',
			'hang_microseconds' => 1500000,
		]);
		try {
			$raw = file_get_contents($server->identityPath());
			$client = $this->makeClient($server, $store, 200);
			try {
				$client->getLogins('https://example.com');
				$this->fail('Expected TimeoutException');
			} catch (TimeoutException $e) {
				$this->assertStringContainsString('No response from KeePassXC', $e->getMessage());
			}
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame($raw, file_get_contents($server->identityPath()));
		} finally {
			$server->stop();
		}
	}

	public function testAsynchronousGeneratePasswordWaitsForResultAndStaysSynced(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'generate_password' => 'async-secret',
			'generate_password_async' => true,
			'generate_password_delay_us' => 80000,
		]);
		try {
			$client = $this->makeClient($server, $store);
			$result = $client->generatePassword();
			$this->assertSame('async-secret', $result['password']);
			$this->assertSame(1, $server->actionCount('generate-password'));

			// A following request must not consume a stale asynchronous frame.
			$hash = $client->getDatabaseHash();
			$this->assertSame('fake-database-hash', $hash['hash']);
			$this->assertSame(1, $server->actionCount('get-databasehash'));
		} finally {
			$server->stop();
		}
	}

	public function testAsynchronousGeneratePasswordCancellationKeepsConnectionSynced(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'generate_password_async' => true,
			'generate_password_async_cancel' => true,
			'generate_password_delay_us' => 30000,
		]);
		try {
			$client = $this->makeClient($server, $store);
			try {
				$client->generatePassword();
				$this->fail('Expected KeePassXCException');
			} catch (KeePassXCException $e) {
				$this->assertSame(6, $e->getErrorCode());
				$this->assertStringContainsString('Action cancelled or denied', $e->getMessage());
			}

			$hash = $client->getDatabaseHash();
			$this->assertSame('fake-database-hash', $hash['hash']);
			$this->assertSame(1, $server->actionCount('generate-password'));
		} finally {
			$server->stop();
		}
	}

	public function testLockBroadcastIsSkippedAndLockedStateIsReported(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'prepend_frames' => [
				'lock-database' => ['{"action":"database-locked"}'],
			],
			'coalesce_prepend' => true,
		]);
		try {
			$client = $this->makeClient($server, $store);
			$hash = $client->getDatabaseHash();
			$this->assertSame('fake-database-hash', $hash['hash']);

			$lockResult = $client->lockDatabase();
			$this->assertSame('true', $lockResult['success']);

			try {
				$client->getLogins('https://example.com');
				$this->fail('Expected DatabaseNotOpenException');
			} catch (DatabaseNotOpenException $e) {
				$this->assertStringContainsString('locked or not open', $e->getMessage());
			}
			$this->assertSame(1, $server->actionCount('lock-database'));
			$this->assertSame(1, $server->actionCount('get-logins'));
		} finally {
			$server->stop();
		}
	}

	public function testUnlockBroadcastsAreSkippedWithoutFalseAssociationErrors(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'prepend_frames' => [
				'test-associate' => ['{"action":"database-unlocked"}'],
				'get-databasehash' => ['{"action":"database-unlocked"}'],
			],
			'coalesce_prepend' => true,
		]);
		try {
			$client = $this->makeClient($server, $store);
			$hash = $client->getDatabaseHash();
			$this->assertSame('fake-database-hash', $hash['hash']);
			$this->assertSame(1, $server->actionCount('test-associate'));
			$this->assertSame(0, $server->actionCount('associate'));
		} finally {
			$server->stop();
		}
	}

	public function testFragmentedResponseFrameIsReassembled(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'fragment_responses' => true,
		]);
		try {
			$client = $this->makeClient($server, $store);
			$hash = $client->getDatabaseHash();
			$this->assertSame('fake-database-hash', $hash['hash']);
		} finally {
			$server->stop();
		}
	}
}

<?php

use PHPUnit\Framework\TestCase;
use EnchiladaMCP\McpServer;
use KeePassXCMcp\Config\AppConfig;
use KeePassXCMcp\Protocol\Client;
use KeePassXCMcp\Protocol\Crypto;
use KeePassXCMcp\Protocol\IdentityStore;

require_once __DIR__ . '/lib/FakeKeePassXC.php';

class ToolsTest extends TestCase
{
	private function makeClient(FakeKeePassXC $server, ?IdentityStore $store = null): Client
	{
		$config = new AppConfig(
			null,
			19455,
			$server->socketPath(),
			2000,
			2000,
			2000,
			null,
			null,
			'debug',
			false,
			null
		);
		return new Client($config, $store ?? new IdentityStore($server->identityPath()));
	}

	private function startServerWithIdentity(array $config = []): array
	{
		$keys = Crypto::generateKeyPair();
		$identity = [
			'id' => 'keepassxc-mcp',
			'idKey' => Crypto::encodeBase64($keys['public']),
			'secretKey' => Crypto::encodeBase64($keys['secret']),
		];
		$config['associations'] = [$identity['id'] => $identity['idKey']];
		$server = new FakeKeePassXC($config);
		$store = new IdentityStore($server->identityPath());
		$store->save($identity);
		return [$server, $store];
	}

	private function mcpServer(Client $client): McpServer
	{
		$server = new McpServer('keepassxc-mcp', '1.0.1');
		enchilada_mcp_register_tools($server, null, $client);
		return $server;
	}

	private function call(McpServer $server, string $name, array $arguments = []): array
	{
		$response = $server->handleRequest([
			'jsonrpc' => '2.0',
			'id' => 1,
			'method' => 'tools/call',
			'params' => ['name' => $name, 'arguments' => $arguments],
		]);
		return $response['result'] ?? [];
	}

	public function testRegistryExposesExpectedToolCatalog(): void
	{
		$server = new FakeKeePassXC();
		try {
			$mcp = $this->mcpServer($this->makeClient($server));
			$response = $mcp->handleRequest([
				'jsonrpc' => '2.0',
				'id' => 1,
				'method' => 'tools/list',
			]);
			$tools = $response['result']['tools'] ?? [];
			$names = array_column($tools, 'name');
			$this->assertSame([
				'get_logins',
				'get_totp',
				'set_login',
				'generate_password',
				'lock_database',
				'get_database_groups',
				'get_database_hash',
				'associate',
			], $names);
		} finally {
			$server->stop();
		}
	}

	public function testToolCallsFormatResponses(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'totp' => '654321',
			'hash' => 'abc123hash',
			'generate_password' => 'generated-secret',
		]);
		try {
			$client = $this->makeClient($server, $store);
			$mcp = $this->mcpServer($client);

			$result = $this->call($mcp, 'get_logins', ['url' => 'https://example.com']);
			$text = $result['content'][0]['text'] ?? '';
			$this->assertFalse($result['isError'] ?? false);
			$this->assertStringContainsString('Found 1 credential(s):', $text);
			$this->assertStringContainsString('  Name: Example Login', $text);
			$this->assertStringContainsString('  Login: alice', $text);
			$this->assertStringContainsString('  Password: secret-password', $text);
			$this->assertStringContainsString('  UUID: 11111111-1111-1111-1111-111111111111', $text);

			$result = $this->call($mcp, 'get_totp', ['uuid' => '11111111-1111-1111-1111-111111111111']);
			$this->assertSame('TOTP: 654321', $result['content'][0]['text'] ?? '');

			$result = $this->call($mcp, 'set_login', [
				'url' => 'https://example.com',
				'login' => 'bob',
				'password' => 'new-password',
				'group' => 'Root',
			]);
			$this->assertSame('Credentials saved successfully.', $result['content'][0]['text'] ?? '');
			$this->assertSame(1, $server->actionCount('set-login'));

			$result = $this->call($mcp, 'get_database_hash');
			$text = $result['content'][0]['text'] ?? '';
			$this->assertStringContainsString('Database hash: abc123hash', $text);
			$this->assertStringContainsString('KeePassXC version: 2.7.0', $text);

			$result = $this->call($mcp, 'get_database_groups');
			$text = $result['content'][0]['text'] ?? '';
			$this->assertStringContainsString('Default group: Root', $text);
			$this->assertStringContainsString('- Root (root-uuid)', $text);
			$this->assertStringContainsString('  - KeePassXC-Browser Passwords (child-uuid)', $text);

			$result = $this->call($mcp, 'generate_password');
			$this->assertSame('Generated password: generated-secret', $result['content'][0]['text'] ?? '');

			$result = $this->call($mcp, 'lock_database');
			$this->assertSame('Database locked.', $result['content'][0]['text'] ?? '');
		} finally {
			$server->stop();
		}
	}

	public function testGetLoginsNoEntriesReturnsNotErrorText(): void
	{
		[$server, $store] = $this->startServerWithIdentity(['get_logins_none' => true]);
		try {
			$mcp = $this->mcpServer($this->makeClient($server, $store));
			$result = $this->call($mcp, 'get_logins', ['url' => 'https://example.com']);
			$this->assertFalse($result['isError'] ?? false);
			$this->assertSame('No credentials found for this URL.', $result['content'][0]['text'] ?? '');
			$this->assertSame(0, $server->actionCount('associate'));
		} finally {
			$server->stop();
		}
	}

	public function testOmittedDefaultGroupFallsBackToFirstRootGroup(): void
	{
		[$server, $store] = $this->startServerWithIdentity([
			'omit_default_group' => true,
		]);
		try {
			$mcp = $this->mcpServer($this->makeClient($server, $store));
			$result = $this->call($mcp, 'get_database_groups');
			$text = $result['content'][0]['text'] ?? '';
			$this->assertStringStartsWith("Default group: Root\n\n", $text);
			$this->assertStringContainsString('- Root (root-uuid)', $text);
		} finally {
			$server->stop();
		}
	}

	public function testGetDatabaseHashDescriptionMatchesUpstreamBehavior(): void
	{
		$server = new FakeKeePassXC();
		try {
			$mcp = $this->mcpServer($this->makeClient($server));
			$response = $mcp->handleRequest([
				'jsonrpc' => '2.0',
				'id' => 1,
				'method' => 'tools/list',
			]);
			$tools = $response['result']['tools'] ?? [];
			$byName = [];
			foreach ($tools as $tool) {
				$byName[$tool['name']] = $tool;
			}
			$description = $byName['get_database_hash']['description'] ?? '';
			$this->assertStringContainsString('root group UUID', $description);
			$this->assertStringNotContainsString('detecting if the database has changed', $description);
		} finally {
			$server->stop();
		}
	}

	public function testDoubleEncodedGroupsResponseIsDecoded(): void
	{
		$groups = [
			'groups' => [[
				'name' => 'Vault Root',
				'uuid' => 'vault-root-uuid',
				'children' => [[
					'name' => 'Nested',
					'uuid' => 'nested-uuid',
					'children' => [],
				]],
			]],
		];
		[$server, $store] = $this->startServerWithIdentity([
			'database_groups_json' => json_encode($groups),
			'default_group' => 'Vault Root',
		]);
		try {
			$mcp = $this->mcpServer($this->makeClient($server, $store));
			$result = $this->call($mcp, 'get_database_groups');
			$text = $result['content'][0]['text'] ?? '';
			$this->assertStringContainsString('Default group: Vault Root', $text);
			$this->assertStringContainsString('- Vault Root (vault-root-uuid)', $text);
			$this->assertStringContainsString('  - Nested (nested-uuid)', $text);
		} finally {
			$server->stop();
		}
	}

	public function testAssociationFailureIsToolErrorAndNeverAssociates(): void
	{
		$keys = Crypto::generateKeyPair();
		$identity = [
			'id' => 'keepassxc-mcp',
			'idKey' => Crypto::encodeBase64($keys['public']),
			'secretKey' => Crypto::encodeBase64($keys['secret']),
		];
		$server = new FakeKeePassXC([
			'associations' => ['keepassxc-mcp' => Crypto::encodeBase64(Crypto::generateKeyPair()['public'])],
			'allow_associate' => true,
		]);
		try {
			$store = new IdentityStore($server->identityPath());
			$store->save($identity);
			$raw = file_get_contents($server->identityPath());
			$mcp = $this->mcpServer($this->makeClient($server, $store));
			$result = $this->call($mcp, 'get_logins', ['url' => 'https://example.com']);
			$this->assertTrue($result['isError'] ?? false);
			$this->assertStringContainsString('not recognized', $result['content'][0]['text'] ?? '');
			$this->assertSame(0, $server->actionCount('associate'));
			$this->assertSame($raw, file_get_contents($server->identityPath()));
		} finally {
			$server->stop();
		}
	}

	public function testAssociateToolCreatesAndSavesIdentity(): void
	{
		$server = new FakeKeePassXC(['associate_id' => 'tool-assoc']);
		try {
			$store = new IdentityStore($server->identityPath());
			$mcp = $this->mcpServer($this->makeClient($server, $store));
			$result = $this->call($mcp, 'associate');
			$this->assertFalse($result['isError'] ?? false);
			$this->assertSame('Successfully associated with database as "tool-assoc".', $result['content'][0]['text'] ?? '');
			$this->assertSame(1, $server->actionCount('associate'));
			$this->assertSame('tool-assoc', $store->load()['id']);
		} finally {
			$server->stop();
		}
	}
}

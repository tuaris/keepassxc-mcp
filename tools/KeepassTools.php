<?php
/**
 * KeePassXC MCP Server - MCP tool definitions.
 *
 * @package    KeePassXCMcp
 * @copyright  2026 Daniel Morante
 * @license    BSD-2-Clause
 */

use EnchiladaMCP\McpTool;
use EnchiladaMCP\ToolResult;
use KeePassXCMcp\Protocol\Client;
use KeePassXCMcp\Protocol\KeePassXCException;

class KeepassTools
{
	public function __construct(private Client $client)
	{
	}

	#[McpTool(
		name: 'get_logins',
		description: 'Retrieve saved credentials (username + password) from KeePassXC for a given URL. Returns all matching entries including login, password, name, and UUID.',
		inputSchema: [
			'type' => 'object',
			'properties' => [
				'url' => [
					'type' => 'string',
					'description' => 'URL to look up credentials for (e.g. https://example.com)',
				],
				'submitUrl' => [
					'type' => 'string',
					'description' => 'Optional form submit URL for more specific matching',
				],
			],
			'required' => ['url'],
		],
		readOnlyHint: true,
		idempotentHint: true
	)]
	public function get_logins(string $url, ?string $submitUrl = null): ToolResult
	{
		try {
			$result = $this->client->getLogins($url, ($submitUrl !== null && $submitUrl !== '') ? $submitUrl : null);
		} catch (KeePassXCException $e) {
			if ($e->getErrorCode() === Client::ERR_NO_LOGINS_FOUND) {
				return ToolResult::text('No credentials found for this URL.');
			}
			throw $e;
		}

		$entries = $result['entries'] ?? [];
		if (!is_array($entries) || $entries === []) {
			return ToolResult::text('No credentials found for this URL.');
		}

		$lines = [];
		foreach (array_values($entries) as $index => $entry) {
			if (!is_array($entry)) {
				continue;
			}
			$parts = [
				'Entry ' . ($index + 1) . ':',
				'  Name: ' . self::stringValue($entry['name'] ?? 'N/A'),
				'  Login: ' . self::stringValue($entry['login'] ?? 'N/A'),
				'  Password: ' . self::stringValue($entry['password'] ?? 'N/A'),
				'  UUID: ' . self::stringValue($entry['uuid'] ?? 'N/A'),
			];
			if (($entry['expired'] ?? null) === 'true' || ($entry['expired'] ?? null) === true) {
				$parts[] = '  WARNING: expired';
			}
			if (!empty($entry['totp'])) {
				$parts[] = '  TOTP: ' . self::stringValue($entry['totp']);
			}
			if (!empty($entry['stringFields']) && is_array($entry['stringFields'])) {
				$fields = [];
				foreach ($entry['stringFields'] as $field) {
					if (!is_array($field)) {
						continue;
					}
					foreach ($field as $key => $value) {
						$fields[] = $key . '=' . self::stringValue($value);
					}
				}
				if ($fields !== []) {
					$parts[] = '  Custom fields: ' . implode(', ', $fields);
				}
			}
			$lines[] = implode("\n", $parts);
		}

		$count = count($lines);
		return ToolResult::text("Found {$count} credential(s):\n\n" . implode("\n\n", $lines));
	}

	#[McpTool(
		name: 'get_totp',
		description: 'Get the current TOTP (time-based one-time password) code for a KeePassXC entry. Requires the entry UUID (obtain via get_logins first).',
		inputSchema: [
			'type' => 'object',
			'properties' => [
				'uuid' => [
					'type' => 'string',
					'description' => 'UUID of the KeePassXC entry',
				],
			],
			'required' => ['uuid'],
		],
		readOnlyHint: true
	)]
	public function get_totp(string $uuid): ToolResult
	{
		$result = $this->client->getTotp($uuid);
		return ToolResult::text('TOTP: ' . self::stringValue($result['totp'] ?? 'N/A'));
	}

	#[McpTool(
		name: 'set_login',
		description: 'Save or update credentials in KeePassXC. To update an existing entry, provide its uuid.',
		inputSchema: [
			'type' => 'object',
			'properties' => [
				'url' => [
					'type' => 'string',
					'description' => 'URL for the credential',
				],
				'login' => [
					'type' => 'string',
					'description' => 'Username / login',
				],
				'password' => [
					'type' => 'string',
					'description' => 'Password',
				],
				'submitUrl' => [
					'type' => 'string',
					'description' => 'Form submit URL',
				],
				'group' => [
					'type' => 'string',
					'description' => 'Target group name',
				],
				'groupUuid' => [
					'type' => 'string',
					'description' => 'Target group UUID',
				],
				'uuid' => [
					'type' => 'string',
					'description' => 'Entry UUID (for updating an existing entry)',
				],
			],
			'required' => ['url', 'login', 'password'],
		],
		destructiveHint: true
	)]
	public function set_login(
		string $url,
		string $login,
		string $password,
		?string $submitUrl = null,
		?string $group = null,
		?string $groupUuid = null,
		?string $uuid = null
	): ToolResult {
		$params = [
			'url' => $url,
			'login' => $login,
			'password' => $password,
		];
		foreach ([
			'submitUrl' => $submitUrl,
			'group' => $group,
			'groupUuid' => $groupUuid,
			'uuid' => $uuid,
		] as $key => $value) {
			if ($value !== null && $value !== '') {
				$params[$key] = $value;
			}
		}

		$result = $this->client->setLogin($params);
		if (Client::succeeded($result)) {
			return ToolResult::text('Credentials saved successfully.');
		}
		return ToolResult::text('Result: ' . json_encode($result, JSON_UNESCAPED_SLASHES));
	}

	#[McpTool(
		name: 'generate_password',
		description: "Generate a random password using KeePassXC's password generator. Note: this may open the KeePassXC password generator dialog on the host and wait for the user to confirm.",
		inputSchema: [
			'type' => 'object',
			'properties' => new stdClass(),
		],
		readOnlyHint: true
	)]
	public function generate_password(): ToolResult
	{
		$result = $this->client->generatePassword();
		return ToolResult::text('Generated password: ' . self::stringValue($result['password'] ?? 'N/A'));
	}

	#[McpTool(
		name: 'lock_database',
		description: 'Lock the currently open KeePassXC database.',
		inputSchema: [
			'type' => 'object',
			'properties' => new stdClass(),
		]
	)]
	public function lock_database(): ToolResult
	{
		$this->client->lockDatabase();
		return ToolResult::text('Database locked.');
	}

	#[McpTool(
		name: 'get_database_groups',
		description: 'List all groups (folders) in the KeePassXC database as a tree.',
		inputSchema: [
			'type' => 'object',
			'properties' => new stdClass(),
		],
		readOnlyHint: true,
		idempotentHint: true
	)]
	public function get_database_groups(): ToolResult
	{
		$result = $this->decodeMaybeJson($this->client->getDatabaseGroups());
		if (!is_array($result)) {
			$result = [];
		}

		$groupsObject = $this->decodeMaybeJson($result['groups'] ?? []);
		if (is_array($groupsObject) && isset($groupsObject['groups']) && is_array($groupsObject['groups'])) {
			$groups = $groupsObject['groups'];
		} elseif (is_array($groupsObject) && array_is_list($groupsObject)) {
			$groups = $groupsObject;
		} else {
			$groups = [];
		}

		$lines = [];
		$firstRootName = null;
		foreach ($groups as $group) {
			if (is_array($group)) {
				$lines[] = $this->formatGroup($group, 0);
				if ($firstRootName === null && isset($group['name'])) {
					$firstRootName = self::stringValue($group['name']);
				}
			}
		}
		$tree = $lines !== [] ? implode("\n", $lines) : 'No groups';

		$default = $result['defaultGroup'] ?? null;
		if (!is_string($default) || trim($default) === '') {
			$default = ($firstRootName !== null && $firstRootName !== 'N/A' && $firstRootName !== '')
				? $firstRootName
				: 'N/A';
		}
		return ToolResult::text("Default group: {$default}\n\n{$tree}");
	}

	#[McpTool(
		name: 'get_database_hash',
		description: "Get KeePassXC's database hash (SHA-256 of the database root group UUID) and KeePassXC version. This identifies the database; entry changes do not change the hash.",
		inputSchema: [
			'type' => 'object',
			'properties' => new stdClass(),
		],
		readOnlyHint: true,
		idempotentHint: true
	)]
	public function get_database_hash(): ToolResult
	{
		$result = $this->client->getDatabaseHash();
		return ToolResult::text(
			'Database hash: ' . self::stringValue($result['hash'] ?? 'N/A') . "\n"
			. 'KeePassXC version: ' . self::stringValue($result['version'] ?? 'N/A')
		);
	}

	#[McpTool(
		name: 'associate',
		description: 'Manually create a new association with the currently open KeePassXC database. Only call this when the user explicitly requests a new association. A prompt appears in KeePassXC asking for a connection name; the existing identity is replaced only if the prompt is accepted. Usually not needed: the server associates automatically on first use when no identity file exists, and never re-registers on its own.',
		inputSchema: [
			'type' => 'object',
			'properties' => new stdClass(),
		]
	)]
	public function associate(): ToolResult
	{
		$identity = $this->client->associate();
		return ToolResult::text('Successfully associated with database as "' . $identity['id'] . '".');
	}

	private function decodeMaybeJson(mixed $value): mixed
	{
		$attempts = 0;
		while (is_string($value) && $attempts < 2) {
			$attempts++;
			$decoded = json_decode($value, true);
			if (json_last_error() !== JSON_ERROR_NONE) {
				break;
			}
			$value = $decoded;
		}
		return $value;
	}

	/**
	 * @param array<string,mixed> $group
	 */
	private function formatGroup(array $group, int $depth): string
	{
		$indent = str_repeat('  ', $depth);
		$text = $indent . '- ' . self::stringValue($group['name'] ?? '?')
			. ' (' . self::stringValue($group['uuid'] ?? '?') . ')';
		$children = $group['children'] ?? [];
		if (is_array($children)) {
			foreach ($children as $child) {
				if (is_array($child)) {
					$text .= "\n" . $this->formatGroup($child, $depth + 1);
				}
			}
		}
		return $text;
	}

	private static function stringValue(mixed $value): string
	{
		if (is_string($value)) {
			return $value;
		}
		if (is_int($value) || is_float($value)) {
			return (string)$value;
		}
		if (is_bool($value)) {
			return $value ? 'true' : 'false';
		}
		if ($value === null) {
			return 'N/A';
		}
		$encoded = json_encode($value, JSON_UNESCAPED_SLASHES);
		return $encoded !== false ? $encoded : 'N/A';
	}
}

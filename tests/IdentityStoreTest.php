<?php

use PHPUnit\Framework\TestCase;
use KeePassXCMcp\Protocol\Crypto;
use KeePassXCMcp\Protocol\IdentityException;
use KeePassXCMcp\Protocol\IdentityStore;

require_once __DIR__ . '/lib/FakeKeePassXC.php';

class IdentityStoreTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$base = rtrim(defined('APPLICATION_TEMPDIR') ? APPLICATION_TEMPDIR : dirname(__DIR__) . '/temp/', '/\\') . '/t/';
		if (!is_dir($base)) {
			mkdir($base, 0700, true);
		}
		$dir = $base . 'i' . bin2hex(random_bytes(2));
		mkdir($dir, 0700);
		$this->dir = $dir;
	}

	protected function tearDown(): void
	{
		if (!is_dir($this->dir)) {
			return;
		}
		$iterator = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator($this->dir, FilesystemIterator::SKIP_DOTS),
			RecursiveIteratorIterator::CHILD_FIRST
		);
		foreach ($iterator as $item) {
			if ($item->isDir()) {
				@rmdir($item->getPathname());
			} else {
				@unlink($item->getPathname());
			}
		}
		@rmdir($this->dir);
	}

	private function identity(): array
	{
		$keys = Crypto::generateKeyPair();
		return [
			'id' => 'opencode-laptop',
			'idKey' => Crypto::encodeBase64($keys['public']),
			'secretKey' => Crypto::encodeBase64($keys['secret']),
		];
	}

	public function testMissingFileLoadsNull(): void
	{
		$store = new IdentityStore($this->dir . '/missing/identity.json');
		$this->assertFalse($store->exists());
		$this->assertNull($store->load());
	}

	public function testSaveCreatesDirectoryAndMode0600AndReloads(): void
	{
		$path = $this->dir . '/nested/share/identity.json';
		$store = new IdentityStore($path);
		$identity = $this->identity();
		$store->save($identity);

		$this->assertFileExists($path);
		$this->assertSame($identity, $store->load());
		if (PHP_OS_FAMILY !== 'Windows') {
			$this->assertSame(0600, fileperms($path) & 0777);
			$this->assertSame(0700, fileperms(dirname($path)) & 0777);
		}
		$this->assertSame([], glob($path . '.tmp.*') ?: []);
	}

	public function testLoadKeepsMissingSecretKeyOptional(): void
	{
		$identity = $this->identity();
		unset($identity['secretKey']);
		$path = $this->dir . '/identity.json';
		file_put_contents($path, json_encode($identity));
		$store = new IdentityStore($path);
		$this->assertSame($identity, $store->load());
	}

	public function testCorruptIdentityIsErrorAndNotTreatedAsMissing(): void
	{
		$path = $this->dir . '/identity.json';
		file_put_contents($path, '{not json');
		$store = new IdentityStore($path);

		try {
			$store->load();
			$this->fail('Expected IdentityException');
		} catch (IdentityException $e) {
			$this->assertStringContainsString('not valid JSON', $e->getMessage());
			$this->assertStringContainsString($path, $e->getMessage());
		}
		$this->assertSame('{not json', file_get_contents($path));
	}

	public function testMalformedKeyRejectedOnLoad(): void
	{
		$path = $this->dir . '/identity.json';
		file_put_contents($path, json_encode([
			'id' => 'x',
			'idKey' => base64_encode('too-short'),
			'secretKey' => base64_encode(random_bytes(32)),
		]));
		$store = new IdentityStore($path);
		$this->expectException(IdentityException::class);
		$store->load();
	}

	public function testSaveRejectsInvalidIdentity(): void
	{
		$store = new IdentityStore($this->dir . '/identity.json');
		$this->expectException(IdentityException::class);
		$store->save(['id' => '', 'idKey' => 'x', 'secretKey' => 'y']);
	}

	public function testDefaultPathMatchesLegacyPythonLocation(): void
	{
		$oldHome = getenv('HOME');
		$oldIdentity = getenv('KEEPASSXC_IDENTITY');
		$fakeHome = $this->dir . '/home';
		mkdir($fakeHome, 0700);
		putenv('HOME=' . $fakeHome);
		putenv('KEEPASSXC_IDENTITY');
		try {
			$store = new IdentityStore();
			$this->assertSame(
				$fakeHome . '/.local/share/keepassxc-mcp/identity.json',
				$store->path()
			);
		} finally {
			if ($oldHome === false) {
				putenv('HOME');
			} else {
				putenv('HOME=' . $oldHome);
			}
			if ($oldIdentity !== false) {
				putenv('KEEPASSXC_IDENTITY=' . $oldIdentity);
			}
		}
	}

	public function testTildeExpansionForExplicitIdentityPath(): void
	{
		$oldHome = getenv('HOME');
		$fakeHome = $this->dir . '/home2';
		mkdir($fakeHome, 0700);
		putenv('HOME=' . $fakeHome);
		try {
			$store = new IdentityStore('~/.local/share/keepassxc-mcp/identity.json');
			$this->assertSame(
				$fakeHome . '/.local/share/keepassxc-mcp/identity.json',
				$store->path()
			);
		} finally {
			if ($oldHome === false) {
				putenv('HOME');
			} else {
				putenv('HOME=' . $oldHome);
			}
		}
	}
}

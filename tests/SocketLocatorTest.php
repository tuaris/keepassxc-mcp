<?php

use PHPUnit\Framework\TestCase;
use KeePassXCMcp\Protocol\SocketLocator;

class SocketLocatorTest extends TestCase
{
	public function testCandidatesIncludeCurrentAndLegacyLocations(): void
	{
		$candidates = SocketLocator::candidates();
		$joined = implode("\n", $candidates);
		$this->assertStringContainsString('app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer', $joined);
		$this->assertStringContainsString('/org.keepassxc.KeePassXC.BrowserServer', $joined);
		$this->assertStringContainsString('/kpxc_server', $joined);
	}

	public function testDetectPrefersNewKeePassXCPathUnderXdgRuntimeDir(): void
	{
		$base = rtrim(defined('APPLICATION_TEMPDIR') ? APPLICATION_TEMPDIR : dirname(__DIR__) . '/temp/', '/\\') . '/t/';
		if (!is_dir($base)) {
			mkdir($base, 0700, true);
		}
		$dir = $base . 'l' . bin2hex(random_bytes(2));
		$socketDir = $dir . '/app/org.keepassxc.KeePassXC';
		mkdir($socketDir, 0700, true);
		$socketPath = $socketDir . '/org.keepassxc.KeePassXC.BrowserServer';
		touch($socketPath);

		$oldXdg = getenv('XDG_RUNTIME_DIR');
		putenv('XDG_RUNTIME_DIR=' . $dir);
		try {
			$this->assertSame($socketPath, SocketLocator::detect());
		} finally {
			if ($oldXdg === false) {
				putenv('XDG_RUNTIME_DIR');
			} else {
				putenv('XDG_RUNTIME_DIR=' . $oldXdg);
			}
			@unlink($socketPath);
			@rmdir($socketDir);
			@rmdir($dir . '/app');
			@rmdir($dir);
		}
	}

	public function testDetectFindsLegacyKpxcServer(): void
	{
		$base = rtrim(defined('APPLICATION_TEMPDIR') ? APPLICATION_TEMPDIR : dirname(__DIR__) . '/temp/', '/\\') . '/t/';
		if (!is_dir($base)) {
			mkdir($base, 0700, true);
		}
		$dir = $base . 'm' . bin2hex(random_bytes(2));
		mkdir($dir, 0700);
		$socketPath = $dir . '/kpxc_server';
		touch($socketPath);

		$oldXdg = getenv('XDG_RUNTIME_DIR');
		putenv('XDG_RUNTIME_DIR=' . $dir);
		try {
			$this->assertSame($socketPath, SocketLocator::detect());
		} finally {
			if ($oldXdg === false) {
				putenv('XDG_RUNTIME_DIR');
			} else {
				putenv('XDG_RUNTIME_DIR=' . $oldXdg);
			}
			@unlink($socketPath);
			@rmdir($dir);
		}
	}
}

<?php
/**
 * KeePassXC MCP Server - KeePassXC browser integration socket discovery.
 *
 * Covers both the current org.keepassxc.KeePassXC.BrowserServer locations
 * and the legacy kpxc_server path.
 *
 * @package    KeePassXCMcp
 * @copyright  2026 Daniel Morante
 * @license    BSD-2-Clause
 */

namespace KeePassXCMcp\Protocol;

final class SocketLocator
{
	/**
	 * Candidate socket paths in detection order.
	 *
	 * @return string[]
	 */
	public static function candidates(): array
	{
		$candidates = [];

		$xdg = getenv('XDG_RUNTIME_DIR');
		if ($xdg !== false && $xdg !== '') {
			$base = rtrim($xdg, '/\\');
			$candidates[] = $base . '/app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer';
			$candidates[] = $base . '/org.keepassxc.KeePassXC.BrowserServer';
			$candidates[] = $base . '/kpxc_server';
		}

		$tmp = getenv('TMPDIR');
		if ($tmp !== false && $tmp !== '') {
			$base = rtrim($tmp, '/\\');
			$candidates[] = $base . '/org.keepassxc.KeePassXC.BrowserServer';
			$candidates[] = $base . '/kpxc_server';
		}

		$uid = function_exists('posix_getuid') ? posix_getuid() : null;
		if ($uid !== null) {
			foreach (["/run/user/{$uid}", "/var/run/user/{$uid}"] as $base) {
				$candidates[] = $base . '/app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer';
				$candidates[] = $base . '/org.keepassxc.KeePassXC.BrowserServer';
				$candidates[] = $base . '/kpxc_server';
			}
		}

		$candidates[] = '/tmp/org.keepassxc.KeePassXC.BrowserServer';
		$candidates[] = '/tmp/kpxc_server';

		return array_values(array_unique($candidates));
	}

	/**
	 * Return the first existing socket path, or null when none is found.
	 */
	public static function detect(): ?string
	{
		foreach (self::candidates() as $path) {
			if (file_exists($path)) {
				return $path;
			}
		}
		return null;
	}
}

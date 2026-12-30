<?php
/**
 * Test fixture: boot the framework and print resolved AppConfig values.
 */

require_once dirname(__DIR__, 2) . '/system/bootstrap.inc.php';

use KeePassXCMcp\Config\AppConfig;

$config = AppConfig::fromSettings($SETTINGS ?? null, $argv);
echo json_encode([
	'host' => $config->host,
	'port' => $config->port,
	'socket' => $config->socketPath,
	'timeout' => $config->timeoutMs,
	'associate_timeout' => $config->associateTimeoutMs,
	'generate_timeout' => $config->generateTimeoutMs,
	'identity' => $config->identityPath,
	'log' => $config->logPath,
	'log_level' => $config->logLevel,
	'log_stderr' => $config->logStderr,
	'io_mode' => $config->ioMode,
	'overlay_leaked' => array_key_exists('overlay', $GLOBALS)
		|| array_key_exists('stringMap', $GLOBALS)
		|| array_key_exists('integerMap', $GLOBALS),
], JSON_UNESCAPED_SLASHES) . "\n";

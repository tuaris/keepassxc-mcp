<?php
/**
 * KEEPASSXC_* and KEEPASSXC_MCP_* environment overlay onto [keepassxc],
 * [log], and [transport]. Environment wins over settings.ini; unset or
 * empty variables are ignored. Runs from includes/settings.inc.php right
 * after $SETTINGS is loaded.
 */

use Enchilada\Config\IniConfig;

(function () {
    global $SETTINGS;

    $overlay = [];
    $stringMap = [
        ['keepassxc', 'host', 'KEEPASSXC_HOST'],
        ['keepassxc', 'socket', 'KEEPASSXC_SOCKET'],
        ['keepassxc', 'identity', 'KEEPASSXC_IDENTITY'],
        ['log', 'file', 'KEEPASSXC_MCP_LOG'],
        ['log', 'level', 'KEEPASSXC_MCP_LOG_LEVEL'],
        ['transport', 'io_mode', 'KEEPASSXC_MCP_IO_MODE'],
    ];
    foreach ($stringMap as [$section, $key, $envName]) {
        $value = getenv($envName);
        if ($value !== false && $value !== '') {
            $overlay[$section][$key] = $value;
        }
    }

    $integerMap = [
        ['keepassxc', 'port', 'KEEPASSXC_PORT'],
        ['keepassxc', 'timeout', 'KEEPASSXC_TIMEOUT'],
    ];
    foreach ($integerMap as [$section, $key, $envName]) {
        $value = getenv($envName);
        if ($value !== false && $value !== '') {
            $overlay[$section][$key] = $value;
        }
    }

    $stderr = getenv('KEEPASSXC_MCP_LOG_STDERR');
    if ($stderr !== false && $stderr !== '') {
        $overlay['log']['stderr'] = $stderr;
    }

    if (!$overlay) {
        return;
    }

    $SETTINGS = ($SETTINGS ?? IniConfig::fromString(''))->withOverlay($overlay);
})();

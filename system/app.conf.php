<?php
/**
 * KeePassXC MCP Server — Application Configuration
 * Enchilada Framework 3.0
 */

define('APPLICATION_NAME', 'KeePassXC MCP Server');
define('APPLICATION_SLUG', 'keepassxc-mcp');
define('APPLICATION_WEBSITE', 'https://pacyworld.dev/pacyworld/keepassxc-mcp');
define('APPLICATION_VERSION', '1.0.0');

define('APPLICATION_ROOT', dirname(__DIR__) . DIRECTORY_SEPARATOR);
define('APPLICATION_CONFDIR', rtrim((getenv('ENCHILADA_CONF_DIR') ?: (@$MULTISITE_CONFDIR ?: APPLICATION_ROOT . 'config')), '/\\') . DIRECTORY_SEPARATOR);
define('APPLICATION_DEBUG', getenv('ENCHILADA_DEBUG_ENABLE'));
define('APPLICATION_USERAGENT', sprintf('%s/%s (%s; U; %s %s) PHP %s', APPLICATION_NAME, APPLICATION_VERSION, php_uname('s'), php_uname('s'), php_uname('r'), phpversion()));
define('APPLICATION_TEMPDIR', rtrim((getenv('ENCHILADA_TEMP_DIR') ?: APPLICATION_ROOT . 'temp'), '/\\') . DIRECTORY_SEPARATOR);
define('APPLICATION_TIMEZONE', 'UTC');

<?php
/**
 * Settings component (interim, pending the Framework configuration registry).
 *
 * Loaded first by system/bootstrap.inc.php. Reads APPLICATION_CONFDIR/settings.ini
 * into $SETTINGS as an Enchilada\Config\IniConfig, or null when the file is
 * absent. includes/settings-*.inc.php overrides run immediately afterwards.
 */

// Load application settings using traditional PHP conf file
@include(APPLICATION_CONFDIR . 'application.conf.php');

// Load application setting using INI style configuration
$SETTINGS = is_file(APPLICATION_CONFDIR . 'settings.ini')
    ? Enchilada\Config\IniConfig::load(APPLICATION_CONFDIR . 'settings.ini')
    : null;

/**
 * Overrides anything in settings.ini with custom code/plugins
 *
 * Auto include anything in the current directory (usually 'includes') with the
 * pattern 'settings-{ANYTING}.inc.php' except for this script
 * (usually 'settings.inc.php')
 */
$settings_override_loader = function() {
	$settings_overrides = array();
	$includes_directory = dir(__DIR__);
	while (false !== ($entry = $includes_directory->read())) {
	    $matches = [];
	    preg_match_all('/^settings-.*\.inc\.php/m', $entry, $matches, PREG_SET_ORDER, 0);

	    // realpath() returns false for phar:// paths; keep the stream path in that case.
	    $path = __DIR__ . DIRECTORY_SEPARATOR . $entry;
	    $resolved = realpath($path);
	    $file = ($resolved !== false) ? $resolved : $path;

	    if(is_file($file) && $file != __FILE__ && !empty($matches)){
		$settings_overrides[] = $file;
	    }
	}
	$includes_directory->close();
	return $settings_overrides;
};

// Load overriden settings
foreach ($settings_override_loader() as $include_file) {
    include $include_file;
}
// Clean Up
unset($settings_override_loader);

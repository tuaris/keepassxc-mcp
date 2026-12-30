<?php

use PHPUnit\Framework\TestCase;

class ArchitectureTest extends TestCase
{
	public function testNoLegacyConfigApiOrArraySettingsInApplicationCode(): void
	{
		$roots = [
			dirname(__DIR__) . '/classes/KeePassXCMcp',
			dirname(__DIR__) . '/tools',
			dirname(__DIR__) . '/bin',
			dirname(__DIR__) . '/includes',
		];
		foreach ($roots as $root) {
			$iterator = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)
			);
			foreach ($iterator as $file) {
				if (!$file->isFile()) {
					continue;
				}
				$content = (string)file_get_contents($file->getPathname());
				$relative = substr($file->getPathname(), strlen(dirname(__DIR__)) + 1);
				$this->assertStringNotContainsString('Enchilada\\Core\\Config', $content, $relative);
				$this->assertStringNotContainsString('Config::Get(', $content, $relative);
				if (!str_ends_with($relative, 'includes/settings-keepassxc-env.inc.php')
					&& !str_ends_with($relative, 'includes/settings.inc.php')) {
					$this->assertDoesNotMatchRegularExpression('/\\$SETTINGS\\s*\\[/', $content, $relative);
				}
			}
		}
	}

	public function testIniConfigIsVendoredOnlyUnderClasses(): void
	{
		$this->assertFileExists(dirname(__DIR__) . '/classes/Enchilada/Config/IniConfig.class.php');
		$this->assertFileDoesNotExist(dirname(__DIR__) . '/libraries/Enchilada/Config/IniConfig.class.php');
		$this->assertFileDoesNotExist(dirname(__DIR__) . '/classes/Enchilada/Core/Config.class.php');
		$reflection = new ReflectionClass(Enchilada\Config\IniConfig::class);
		$this->assertStringEndsWith('/classes/Enchilada/Config/IniConfig.class.php', $reflection->getFileName());
	}

	public function testVendoredFrameworkBootstrapAndAutoloaderArePresent(): void
	{
		$this->assertFileExists(dirname(__DIR__) . '/system/bootstrap.inc.php');
		$this->assertFileExists(dirname(__DIR__) . '/system/autoload.inc.php');
		$this->assertFileExists(dirname(__DIR__) . '/libraries/EnchiladaMCP/McpServer.class.php');
		$this->assertFileExists(dirname(__DIR__) . '/libraries/Enchilada/Tortilla/StdioTransport.php');
		$this->assertFileExists(dirname(__DIR__) . '/includes/mcp.inc.php');
	}

	public function testToolsDirectoryUsesCanonicalIncludeRegistration(): void
	{
		$include = (string)file_get_contents(dirname(__DIR__) . '/includes/mcp.inc.php');
		$this->assertStringContainsString('function enchilada_mcp_register_tools', $include);
		$this->assertStringContainsString('scandir', $include);
	}
}

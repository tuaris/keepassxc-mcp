<?php
/**
 * KeePassXC MCP Server - NaCl box helpers for the browser integration protocol.
 *
 * Uses the same X25519 + XSalsa20-Poly1305 construction as
 * crypto_box_easy / PyNaCl Box.encrypt with an explicit nonce.
 *
 * @package    KeePassXCMcp
 * @copyright  2026 Daniel Morante
 * @license    BSD-2-Clause
 */

namespace KeePassXCMcp\Protocol;

final class Crypto
{
	public const KEY_BYTES = 32;
	public const NONCE_BYTES = 24;

	/**
	 * Generate an X25519 box key pair.
	 *
	 * @return array{secret:string,public:string}
	 */
	public static function generateKeyPair(): array
	{
		try {
			$keypair = sodium_crypto_box_keypair();
		} catch (\SodiumException $e) {
			throw new ProtocolException('Failed to generate encryption key pair: ' . $e->getMessage(), 0, $e);
		}

		return [
			'secret' => sodium_crypto_box_secretkey($keypair),
			'public' => sodium_crypto_box_publickey($keypair),
		];
	}

	public static function seal(string $plaintext, string $nonce, string $mySecretKey, string $theirPublicKey): string
	{
		self::assertLength($mySecretKey, self::KEY_BYTES, 'secret key');
		self::assertLength($theirPublicKey, self::KEY_BYTES, 'public key');
		self::assertLength($nonce, self::NONCE_BYTES, 'nonce');

		$keypair = sodium_crypto_box_keypair_from_secretkey_and_publickey($mySecretKey, $theirPublicKey);
		try {
			$ciphertext = sodium_crypto_box($plaintext, $nonce, $keypair);
		} catch (\SodiumException $e) {
			throw new ProtocolException('Failed to encrypt message: ' . $e->getMessage(), 0, $e);
		}

		if (!is_string($ciphertext)) {
			throw new ProtocolException('Failed to encrypt message');
		}

		return $ciphertext;
	}

	public static function open(string $ciphertext, string $nonce, string $mySecretKey, string $theirPublicKey): string
	{
		self::assertLength($mySecretKey, self::KEY_BYTES, 'secret key');
		self::assertLength($theirPublicKey, self::KEY_BYTES, 'public key');
		self::assertLength($nonce, self::NONCE_BYTES, 'nonce');

		$keypair = sodium_crypto_box_keypair_from_secretkey_and_publickey($mySecretKey, $theirPublicKey);
		try {
			$plaintext = sodium_crypto_box_open($ciphertext, $nonce, $keypair);
		} catch (\SodiumException $e) {
			throw new ProtocolException('Failed to decrypt message: ' . $e->getMessage(), 0, $e);
		}

		if (!is_string($plaintext)) {
			throw new ProtocolException('Failed to decrypt message');
		}

		return $plaintext;
	}

	public static function encodeBase64(string $data): string
	{
		return base64_encode($data);
	}

	public static function decodeBase64(string $value): string
	{
		$decoded = base64_decode($value, true);
		if ($decoded === false) {
			throw new ProtocolException('Invalid base64 data');
		}
		return $decoded;
	}

	private static function assertLength(string $value, int $expected, string $label): void
	{
		if (strlen($value) !== $expected) {
			throw new ProtocolException("Invalid {$label} length: expected {$expected} bytes, got " . strlen($value));
		}
	}
}

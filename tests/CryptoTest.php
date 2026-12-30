<?php

use PHPUnit\Framework\TestCase;
use KeePassXCMcp\Protocol\Crypto;
use KeePassXCMcp\Protocol\ProtocolException;

class CryptoTest extends TestCase
{
	public function testRoundTripWithGeneratedKeys(): void
	{
		$alice = Crypto::generateKeyPair();
		$bob = Crypto::generateKeyPair();
		$nonce = random_bytes(Crypto::NONCE_BYTES);
		$plaintext = '{"action":"get-logins","url":"https://example.com"}';

		$ciphertext = Crypto::seal($plaintext, $nonce, $alice['secret'], $bob['public']);
		$this->assertSame($plaintext, Crypto::open($ciphertext, $nonce, $bob['secret'], $alice['public']));
	}

	public function testCiphertextMatchesPyNaClBoxVector(): void
	{
		// Vector generated with PyNaCl Box(alice, bob.public_key).encrypt(pt, nonce).ciphertext
		$aliceSk = base64_decode('AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=', true);
		$alicePk = base64_decode('j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8=', true);
		$bobSk = base64_decode('ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=', true);
		$bobPk = base64_decode('NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ=', true);
		$nonce = base64_decode('AAECAwQFBgcICQoLDA0ODxAREhMUFRYX', true);
		$plaintext = '{"action":"test","value":"hello world"}';
		$expected = 'UI2y8/S0MhBk/Ju1iTEoqRjw3lMIESfBY0mUhUHZg7QhlPYcLdzlj0e7QNqukPfkg/pEyc5BWw==';

		$ciphertext = Crypto::seal($plaintext, $nonce, $aliceSk, $bobPk);
		$this->assertSame(base64_encode($ciphertext), $expected);
		$this->assertSame($plaintext, Crypto::open($ciphertext, $nonce, $bobSk, $alicePk));
	}

	public function testTamperedCiphertextFails(): void
	{
		$alice = Crypto::generateKeyPair();
		$bob = Crypto::generateKeyPair();
		$nonce = random_bytes(Crypto::NONCE_BYTES);
		$ciphertext = Crypto::seal('hello', $nonce, $alice['secret'], $bob['public']);
		$ciphertext[0] = chr(ord($ciphertext[0]) ^ 0x01);

		$this->expectException(ProtocolException::class);
		Crypto::open($ciphertext, $nonce, $bob['secret'], $alice['public']);
	}

	public function testInvalidBase64Rejected(): void
	{
		$this->expectException(ProtocolException::class);
		Crypto::decodeBase64('***not-base64***');
	}

	public function testNonceLengthEnforced(): void
	{
		$alice = Crypto::generateKeyPair();
		$bob = Crypto::generateKeyPair();
		$this->expectException(ProtocolException::class);
		Crypto::seal('hello', 'short', $alice['secret'], $bob['public']);
	}
}

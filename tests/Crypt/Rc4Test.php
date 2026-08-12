<?php

namespace Ahmaadkhader\PdfToHtml\Tests\Crypt;

use Ahmaadkhader\PdfToHtml\Crypt\Rc4;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Known-answer tests for the RC4 implementation.
 *
 * Modern OpenSSL builds no longer ship RC4, so this cipher is hand written
 * and cannot lean on openssl_decrypt() to prove it right. The vectors below
 * are the long-published RC4 test vectors, so a mistake in the key schedule
 * or the keystream shows up here rather than as an unreadable PDF.
 */
class Rc4Test extends TestCase {

  /**
   * Published RC4 vectors: key, plaintext and expected ciphertext in hex.
   *
   * @return array<string, array{string, string, string}>
   *   Test cases keyed by the plaintext.
   */
  public static function vectors(): array {
    return [
      'Plaintext' => ['Key', 'Plaintext', 'bbf316e8d940af0ad3'],
      'pedia' => ['Wiki', 'pedia', '1021bf0420'],
      'Attack at dawn' => ['Secret', 'Attack at dawn', '45a01f645fc35b383552544b9bf5'],
    ];
  }

  /**
   * Tests the published RFC 6229 style vectors.
   *
   * @param string $key
   *   The RC4 key.
   * @param string $plaintext
   *   The input.
   * @param string $expected
   *   The expected ciphertext, hex encoded.
   */
  #[DataProvider('vectors')]
  public function testEncryptsToKnownCiphertext(string $key, string $plaintext, string $expected): void {
    $this->assertSame($expected, bin2hex(Rc4::apply($key, $plaintext)));
  }

  /**
   * Tests that applying the keystream twice returns the original bytes.
   *
   * @param string $key
   *   The RC4 key.
   * @param string $plaintext
   *   The expected output.
   * @param string $expected
   *   The ciphertext, hex encoded.
   */
  #[DataProvider('vectors')]
  public function testDecryptsBackToPlaintext(string $key, string $plaintext, string $expected): void {
    $cipher = (string) hex2bin($expected);

    $this->assertSame($plaintext, Rc4::apply($key, $cipher));
  }

  /**
   * Tests that an empty key or empty data is returned untouched.
   */
  public function testEmptyInputsAreReturnedUnchanged(): void {
    $this->assertSame('data', Rc4::apply('', 'data'));
    $this->assertSame('', Rc4::apply('key', ''));
  }

  /**
   * Tests that keys longer than the data still round-trip.
   */
  public function testLongKeyRoundTrips(): void {
    $key = str_repeat("\x9f\x00\xa1", 20);
    $data = "binary\x00payload\xff";

    $this->assertSame($data, Rc4::apply($key, Rc4::apply($key, $data)));
  }

}

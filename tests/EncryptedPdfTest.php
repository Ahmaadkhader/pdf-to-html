<?php

namespace Ahmaadkhader\PdfToHtml\Tests;

use Ahmaadkhader\PdfToHtml\PdfToHtml;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Tests reading PDFs that declare /Encrypt but are not password protected.
 *
 * Such a file opens without a prompt because its user password is empty, yet
 * its content streams are encrypted for real. Skipping the "secured PDF"
 * check is therefore not enough on its own: without decryption the parser
 * reads ciphertext and yields nothing. These tests assert the text actually
 * comes back, across every scheme the standard security handler defines.
 */
class EncryptedPdfTest extends TestCase {

  /**
   * The conversion engine under test.
   */
  protected PdfToHtml $converter;

  /**
   * Temporary fixture files to clean up.
   */
  protected array $tempFiles = [];

  /**
   * The line of text every fixture contains.
   */
  protected const EXPECTED_TEXT = 'Hello Encrypted World';

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    $this->converter = new PdfToHtml();
  }

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    foreach ($this->tempFiles as $path) {
      @unlink($path);
    }
    $this->tempFiles = [];
  }

  /**
   * Writes an encrypted fixture and registers it for cleanup.
   *
   * @param string $payload
   *   One of the EncryptedPdfFixture constants.
   *
   * @return string
   *   Path to the temporary PDF file.
   */
  protected function encrypted(string $payload): string {
    $path = EncryptedPdfFixture::writeTempPdf($payload);
    $this->tempFiles[] = $path;
    return $path;
  }

  /**
   * Every scheme that an empty user password should open.
   *
   * @return array<string, array{string}>
   *   Test cases keyed by a readable description.
   */
  public static function openableSchemes(): array {
    return [
      'RC4 40-bit, revision 2' => [EncryptedPdfFixture::RC4_40_R2],
      'RC4 128-bit, revision 3' => [EncryptedPdfFixture::RC4_128_R3],
      'RC4 128-bit, revision 4' => [EncryptedPdfFixture::RC4_128_R4],
      'AES-128, revision 4' => [EncryptedPdfFixture::AES_128_R4],
      'AES-256, revision 6' => [EncryptedPdfFixture::AES_256_R6],
    ];
  }

  /**
   * Tests that text comes back from every scheme with an empty user password.
   */
  #[DataProvider('openableSchemes')]
  public function testExtractTextDecryptsFileWithEmptyUserPassword(string $payload): void {
    $path = $this->encrypted($payload);

    $this->assertStringContainsString(self::EXPECTED_TEXT, $this->converter->extractText($path));
  }

  /**
   * Tests that the HTML pipeline decrypts on both of its parsing passes.
   */
  #[DataProvider('openableSchemes')]
  public function testExtractHtmlDecryptsFileWithEmptyUserPassword(string $payload): void {
    $path = $this->encrypted($payload);

    $this->assertStringContainsString(self::EXPECTED_TEXT, $this->converter->extractHtml($path));
  }

  /**
   * Tests that decryption needs no opt-in from the caller.
   *
   * The ignore_encryption option only waives a check; a file that can be
   * decrypted must be readable without asking for anything.
   */
  public function testDecryptionRequiresNoOption(): void {
    $path = $this->encrypted(EncryptedPdfFixture::AES_128_R4);

    $without = $this->converter->extractText($path);
    $with = $this->converter->extractText($path, ['ignore_encryption' => TRUE]);

    $this->assertStringContainsString(self::EXPECTED_TEXT, $without);
    $this->assertSame($without, $with);
  }

  /**
   * Tests that a file behind a real user password is refused, not silently
   * returned as empty text.
   *
   * Reporting the refusal is the honest outcome here: the content cannot be
   * recovered without the password, and returning '' would look like a file
   * that simply had no text in it.
   */
  public function testFileNeedingUserPasswordIsRefused(): void {
    $path = $this->encrypted(EncryptedPdfFixture::AES_256_R6_LOCKED);

    $this->expectException(\Exception::class);
    $this->expectExceptionMessageMatches('/Secured pdf/i');
    $this->converter->extractText($path);
  }

  /**
   * Tests that ignore_encryption still waives the check on a locked file.
   *
   * It cannot decrypt, so the result is empty rather than text, but the
   * caller keeps the option of getting a value back instead of an exception.
   */
  public function testIgnoreEncryptionStillWaivesTheCheckOnLockedFiles(): void {
    $path = $this->encrypted(EncryptedPdfFixture::AES_256_R6_LOCKED);

    $this->assertSame('', $this->converter->extractText($path, ['ignore_encryption' => TRUE]));
  }

  /**
   * Tests that an unencrypted PDF is unaffected by the decryption path.
   */
  public function testUnencryptedFileIsUnchanged(): void {
    $path = PdfFixture::writeTempPdf([['Plain text here', 12, 72, 720]]);
    $this->tempFiles[] = $path;

    $this->assertStringContainsString('Plain text here', $this->converter->extractText($path));
  }

}

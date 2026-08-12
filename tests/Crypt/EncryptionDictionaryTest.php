<?php

namespace Ahmaadkhader\PdfToHtml\Tests\Crypt;

use Ahmaadkhader\PdfToHtml\Crypt\EncryptionDictionary;
use Ahmaadkhader\PdfToHtml\Tests\EncryptedPdfFixture;
use Ahmaadkhader\PdfToHtml\Tests\PdfFixture;
use PHPUnit\Framework\TestCase;

/**
 * Tests reading the encryption dictionary out of raw PDF bytes.
 */
class EncryptionDictionaryTest extends TestCase {

  /**
   * Loads a fixture's raw bytes.
   *
   * @param string $payload
   *   One of the EncryptedPdfFixture constants.
   *
   * @return string
   *   The PDF file contents.
   */
  protected function raw(string $payload): string {
    $path = EncryptedPdfFixture::writeTempPdf($payload);
    $raw = (string) file_get_contents($path);
    @unlink($path);
    return $raw;
  }

  /**
   * Tests that a revision 4 key length is read from the top level.
   *
   * A revision 4 dictionary nests a crypt filter that carries its own
   * /Length, expressed in bytes, and it is written before the top-level
   * /Length in practice. Reading the nested one gives a 16-bit key length,
   * which derives the wrong key and makes the file look password protected.
   */
  public function testRevision4KeyLengthIgnoresTheCryptFilter(): void {
    $dict = EncryptionDictionary::fromRawPdf($this->raw(EncryptedPdfFixture::AES_128_R4));

    $this->assertNotNull($dict);
    $this->assertSame(128, $dict->length);
    $this->assertSame(4, $dict->r);
    $this->assertSame('AESV2', $dict->streamMethod);
  }

  /**
   * Tests that the crypt filter method is resolved through /StmF.
   */
  public function testStreamMethodFollowsTheNamedStreamFilter(): void {
    $rc4 = EncryptionDictionary::fromRawPdf($this->raw(EncryptedPdfFixture::RC4_128_R4));
    $aes256 = EncryptionDictionary::fromRawPdf($this->raw(EncryptedPdfFixture::AES_256_R6));

    $this->assertNotNull($rc4);
    $this->assertNotNull($aes256);
    $this->assertSame('V2', $rc4->streamMethod);
    $this->assertSame('AESV3', $aes256->streamMethod);
    $this->assertSame(256, $aes256->length);
  }

  /**
   * Tests that pre-crypt-filter revisions report RC4 without a /CF entry.
   */
  public function testLegacyRevisionsUseRc4(): void {
    $dict = EncryptionDictionary::fromRawPdf($this->raw(EncryptedPdfFixture::RC4_40_R2));

    $this->assertNotNull($dict);
    $this->assertSame(2, $dict->r);
    $this->assertSame('V2', $dict->streamMethod);
  }

  /**
   * Tests that /EncryptMetadata false is picked up.
   */
  public function testEncryptMetadataFlagIsRead(): void {
    $off = EncryptionDictionary::fromRawPdf($this->raw(EncryptedPdfFixture::RC4_128_R4));
    $on = EncryptionDictionary::fromRawPdf($this->raw(EncryptedPdfFixture::AES_128_R4));

    $this->assertNotNull($off);
    $this->assertNotNull($on);
    $this->assertFalse($off->encryptMetadata);
    $this->assertTrue($on->encryptMetadata);
  }

  /**
   * Tests that the permissions entry survives as a negative number.
   */
  public function testNegativePermissionsAreRead(): void {
    $dict = EncryptionDictionary::fromRawPdf($this->raw(EncryptedPdfFixture::AES_128_R4));

    $this->assertNotNull($dict);
    $this->assertLessThan(0, $dict->p);
  }

  /**
   * Tests that an unencrypted PDF yields no dictionary at all.
   */
  public function testUnencryptedPdfHasNoDictionary(): void {
    $raw = PdfFixture::build([['Hello World', 12, 72, 720]]);

    $this->assertNull(EncryptionDictionary::fromRawPdf($raw));
  }

  /**
   * Tests that a file with no /Encrypt reference reports none.
   */
  public function testReferenceStateIsNoneWithoutAnEncryptEntry(): void {
    $raw = PdfFixture::build([['Hello World', 12, 72, 720]]);

    $this->assertSame(
      EncryptionDictionary::REFERENCE_NONE,
      EncryptionDictionary::referenceState($raw),
    );
  }

  /**
   * Tests that a reference to a missing object reports as dangling.
   */
  public function testReferenceStateIsDanglingWhenTheObjectIsMissing(): void {
    $raw = str_replace(
      '/Root 1 0 R >>',
      '/Root 1 0 R /Encrypt 99 0 R >>',
      PdfFixture::build([['Hello World', 12, 72, 720]]),
    );

    $this->assertSame(
      EncryptionDictionary::REFERENCE_DANGLING,
      EncryptionDictionary::referenceState($raw),
    );
  }

  /**
   * Tests that a real encrypted document reports its object as present.
   */
  public function testReferenceStateIsPresentForRealEncryption(): void {
    $this->assertSame(
      EncryptionDictionary::REFERENCE_PRESENT,
      EncryptionDictionary::referenceState($this->raw(EncryptedPdfFixture::AES_128_R4)),
    );
  }

  /**
   * Tests that a zero-padded object number still resolves.
   *
   * Writers emit padded object numbers and pdfparser skips the padding, so
   * failing to match here would make this class believe a document is not
   * encrypted while the parser reads it as encrypted. That disagreement is
   * what lets an encrypted file slip through as an empty one.
   */
  public function testPaddedObjectNumbersAreResolved(): void {
    $raw = $this->raw(EncryptedPdfFixture::AES_128_R4);

    // Locate the /Encrypt object and pad its definition's object number.
    $this->assertSame(1, preg_match('/\/Encrypt\s+(\d+)\s+(\d+)\s+R/', $raw, $ref));
    $padded = preg_replace(
      '/(?<![0-9])' . (int) $ref[1] . '(\s+' . (int) $ref[2] . '\s+obj)/',
      '00' . (int) $ref[1] . '$1',
      $raw,
      1,
    );
    $this->assertNotSame($raw, $padded, 'The fixture should have been altered.');

    $this->assertSame(
      EncryptionDictionary::REFERENCE_PRESENT,
      EncryptionDictionary::referenceState((string) $padded),
    );
    $this->assertNotNull(EncryptionDictionary::fromRawPdf((string) $padded));
  }

}

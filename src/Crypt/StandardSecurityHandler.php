<?php

namespace Ahmaadkhader\PdfToHtml\Crypt;

/**
 * Implements the PDF standard security handler for an empty user password.
 *
 * This covers the common real-world case the library previously refused: a
 * PDF encrypted with an owner password only. Such a file opens in any viewer
 * without being prompted, because its user password is empty, but its content
 * streams are genuinely encrypted, so skipping the "secured PDF" check alone
 * yields nothing readable. Deriving the file key and decrypting the streams
 * is what actually makes the text available.
 *
 * Supported: revisions 2 and 3 (RC4), revision 4 (RC4 or AES-128) and
 * revisions 5 and 6 (AES-256). A file that needs a real user password cannot
 * be opened here and is reported as such rather than silently returning
 * nothing.
 *
 * @see PDF 32000-1:2008, section 7.6.3
 * @see PDF 2.0 (ISO 32000-2), section 7.6.4 for revision 6
 */
final class StandardSecurityHandler {

  /**
   * The password padding string defined by the specification.
   *
   * An empty user password is represented by this 32-byte string.
   */
  private const PAD = "\x28\xBF\x4E\x5E\x4E\x75\x8A\x41\x64\x00\x4E\x56\xFF\xFA\x01\x08"
    . "\x2E\x2E\x00\xB6\xD0\x68\x3E\x80\x2F\x0C\xA9\xFE\x64\x53\x69\x7A";

  /**
   * Salt appended to the per-object key when AES-128 is in use.
   */
  private const AES_SALT = "\x73\x41\x6C\x54";

  /**
   * Hard ceiling on the revision 6 hashing rounds.
   *
   * The algorithm stops once the last byte of the round output is at most
   * round - 32, which any byte satisfies by round 287, so a well-formed
   * document never comes close to this. The cap exists so a malformed one
   * cannot spin instead of failing.
   */
  private const MAX_HASH_ROUNDS = 512;

  /**
   * Constructs a security handler.
   *
   * @param \Ahmaadkhader\PdfToHtml\Crypt\EncryptionDictionary $dict
   *   The parsed encryption dictionary.
   * @param string $fileKey
   *   The derived file encryption key.
   */
  private function __construct(
    private readonly EncryptionDictionary $dict,
    private readonly string $fileKey,
  ) {}

  /**
   * Builds a handler for a PDF that can be opened with an empty password.
   *
   * @param string $pdf
   *   The complete PDF file contents.
   *
   * @return self|null
   *   The handler, or NULL when the file is not encrypted, uses an
   *   unsupported handler, or requires a real user password.
   */
  public static function fromRawPdf(string $pdf): ?self {
    $dict = EncryptionDictionary::fromRawPdf($pdf);

    return $dict === NULL ? NULL : self::fromDictionary($dict);
  }

  /**
   * Builds a handler from an already parsed encryption dictionary.
   *
   * @param \Ahmaadkhader\PdfToHtml\Crypt\EncryptionDictionary $dict
   *   The parsed encryption dictionary.
   *
   * @return self|null
   *   The handler, or NULL when the document requires a real user password.
   */
  public static function fromDictionary(EncryptionDictionary $dict): ?self {
    $key = $dict->r >= 5 ? self::deriveModernKey($dict) : self::deriveLegacyKey($dict);

    return $key === NULL ? NULL : new self($dict, $key);
  }

  /**
   * Reports whether the file declares encryption at all.
   *
   * Lets a caller tell "not encrypted" apart from "encrypted but locked",
   * which need different messages.
   *
   * @param string $pdf
   *   The complete PDF file contents.
   *
   * @return bool
   *   TRUE if an encryption dictionary is present.
   */
  public static function isEncrypted(string $pdf): bool {
    return EncryptionDictionary::fromRawPdf($pdf) !== NULL;
  }

  /**
   * Decrypts one object's data.
   *
   * @param string $data
   *   The encrypted bytes.
   * @param int $number
   *   The object number.
   * @param int $generation
   *   The generation number.
   *
   * @return string
   *   The decrypted bytes.
   */
  public function decrypt(string $data, int $number, int $generation): string {
    if ($data === '' || $this->dict->streamMethod === 'None') {
      return $data;
    }

    if ($this->dict->streamMethod === 'AESV3') {
      // Revisions 5 and 6 use the file key directly for every object.
      return $this->decryptAes($data, $this->fileKey, 'aes-256-cbc');
    }

    $key = $this->objectKey($number, $generation);

    if ($this->dict->streamMethod === 'AESV2') {
      return $this->decryptAes($data, $key, 'aes-128-cbc');
    }

    return Rc4::apply($key, $data);
  }

  /**
   * Derives the per-object key used by revisions 2 to 4.
   *
   * @param int $number
   *   The object number.
   * @param int $generation
   *   The generation number.
   *
   * @return string
   *   The object key.
   */
  private function objectKey(int $number, int $generation): string {
    $input = $this->fileKey
      // Low three bytes of the object number, low two of the generation,
      // both little endian.
      . substr(pack('V', $number), 0, 3)
      . substr(pack('V', $generation), 0, 2);

    if ($this->dict->streamMethod === 'AESV2') {
      $input .= self::AES_SALT;
    }

    // The object key is never longer than 16 bytes.
    $length = min(strlen($this->fileKey) + 5, 16);

    return substr(md5($input, TRUE), 0, $length);
  }

  /**
   * Decrypts AES-CBC data whose first 16 bytes are the initialisation vector.
   *
   * @param string $data
   *   The encrypted bytes.
   * @param string $key
   *   The AES key.
   * @param string $cipher
   *   The OpenSSL cipher name.
   *
   * @return string
   *   The decrypted bytes, or an empty string if the input is unusable.
   */
  private function decryptAes(string $data, string $key, string $cipher): string {
    if (strlen($data) <= 16) {
      return '';
    }

    $iv = substr($data, 0, 16);
    $body = substr($data, 16);
    // CBC needs whole blocks; trailing garbage would make OpenSSL fail.
    $body = substr($body, 0, intdiv(strlen($body), 16) * 16);
    if ($body === '') {
      return '';
    }

    // Padding is removed by hand so that a file with malformed padding still
    // yields its content instead of making OpenSSL return FALSE.
    $plain = openssl_decrypt($body, $cipher, $key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
    if ($plain === FALSE || $plain === '') {
      return '';
    }

    $pad = ord($plain[strlen($plain) - 1]);
    if ($pad >= 1 && $pad <= 16 && $pad <= strlen($plain)) {
      $plain = substr($plain, 0, -$pad);
    }

    return $plain;
  }

  /**
   * Derives the file key for revisions 2 to 4 (Algorithm 2).
   *
   * @param \Ahmaadkhader\PdfToHtml\Crypt\EncryptionDictionary $dict
   *   The parsed encryption dictionary.
   *
   * @return string|null
   *   The file key, or NULL if the empty user password does not open it.
   */
  private static function deriveLegacyKey(EncryptionDictionary $dict): ?string {
    $input = self::PAD
      . substr($dict->o, 0, 32)
      // /P is signed; mask it so pack() sees the 32-bit two's complement.
      . pack('V', $dict->p & 0xFFFFFFFF)
      . $dict->idFirst;

    // Revision 4 documents that leave metadata unencrypted mix in four
    // extra 0xFF bytes.
    if ($dict->r >= 4 && !$dict->encryptMetadata) {
      $input .= "\xFF\xFF\xFF\xFF";
    }

    $hash = md5($input, TRUE);
    $length = $dict->r === 2 ? 5 : intdiv($dict->length, 8);
    $length = max(5, min(16, $length));

    // Revision 3 and later re-hash 50 times to slow brute forcing.
    if ($dict->r >= 3) {
      for ($i = 0; $i < 50; $i++) {
        $hash = md5(substr($hash, 0, $length), TRUE);
      }
    }

    $key = substr($hash, 0, $length);

    return self::validateLegacyKey($dict, $key) ? $key : NULL;
  }

  /**
   * Checks a revision 2 to 4 key against /U (Algorithm 4 and 5, in reverse).
   *
   * @param \Ahmaadkhader\PdfToHtml\Crypt\EncryptionDictionary $dict
   *   The parsed encryption dictionary.
   * @param string $key
   *   The candidate file key.
   *
   * @return bool
   *   TRUE if the empty user password opens the document.
   */
  private static function validateLegacyKey(EncryptionDictionary $dict, string $key): bool {
    if ($dict->r === 2) {
      return hash_equals(substr($dict->u, 0, 32), Rc4::apply($key, self::PAD));
    }

    $value = Rc4::apply($key, md5(self::PAD . $dict->idFirst, TRUE));
    // 19 further passes, each with every key byte XORed by the round number.
    for ($round = 1; $round <= 19; $round++) {
      $round_key = '';
      for ($i = 0, $len = strlen($key); $i < $len; $i++) {
        $round_key .= chr(ord($key[$i]) ^ $round);
      }
      $value = Rc4::apply($round_key, $value);
    }

    // Only the first 16 bytes are meaningful; the rest is arbitrary padding.
    return hash_equals(substr($dict->u, 0, 16), substr($value, 0, 16));
  }

  /**
   * Derives the file key for revisions 5 and 6 (Algorithm 2.A).
   *
   * @param \Ahmaadkhader\PdfToHtml\Crypt\EncryptionDictionary $dict
   *   The parsed encryption dictionary.
   *
   * @return string|null
   *   The 32-byte file key, or NULL if the empty user password fails.
   */
  private static function deriveModernKey(EncryptionDictionary $dict): ?string {
    if (strlen($dict->u) < 48 || $dict->ue === '') {
      return NULL;
    }

    $validation_salt = substr($dict->u, 32, 8);
    $key_salt = substr($dict->u, 40, 8);

    // An empty user password must reproduce the stored validation hash.
    if (!hash_equals(substr($dict->u, 0, 32), self::hash2B('', $validation_salt, '', $dict->r))) {
      return NULL;
    }

    // The intermediate key unwraps /UE, which holds the real file key.
    $intermediate = self::hash2B('', $key_salt, '', $dict->r);
    $key = openssl_decrypt(
      substr($dict->ue, 0, 32),
      'aes-256-cbc',
      $intermediate,
      OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
      str_repeat("\0", 16),
    );

    return $key === FALSE || strlen($key) !== 32 ? NULL : $key;
  }

  /**
   * Runs the revision 6 password hash (Algorithm 2.B).
   *
   * Revision 5 was an interim Adobe extension and stops at a single SHA-256.
   *
   * @param string $password
   *   The password bytes.
   * @param string $salt
   *   The validation or key salt.
   * @param string $udata
   *   The user key data, empty when hashing a user password.
   * @param int $revision
   *   The security handler revision.
   *
   * @return string
   *   The 32-byte hash.
   */
  private static function hash2B(string $password, string $salt, string $udata, int $revision): string {
    $k = hash('sha256', $password . $salt . $udata, TRUE);
    if ($revision < 6) {
      return $k;
    }

    for ($round = 1; $round <= self::MAX_HASH_ROUNDS; $round++) {
      $k1 = str_repeat($password . $k . $udata, 64);
      $e = openssl_encrypt(
        $k1,
        'aes-128-cbc',
        substr($k, 0, 16),
        OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
        substr($k, 16, 16),
      );
      if ($e === FALSE || $e === '') {
        return $k;
      }

      // The sum of the first 16 bytes selects the next digest.
      $sum = 0;
      for ($i = 0; $i < 16; $i++) {
        $sum += ord($e[$i]);
      }
      $k = match ($sum % 3) {
        0 => hash('sha256', $e, TRUE),
        1 => hash('sha384', $e, TRUE),
        default => hash('sha512', $e, TRUE),
      };

      // At least 64 rounds, then stop once the last byte is small enough.
      if ($round >= 64 && ord($e[strlen($e) - 1]) <= $round - 32) {
        break;
      }
    }

    return substr($k, 0, 32);
  }

}

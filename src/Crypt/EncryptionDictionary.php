<?php

namespace Ahmaadkhader\PdfToHtml\Crypt;

/**
 * Reads a PDF's encryption dictionary straight from the raw file bytes.
 *
 * The values needed to derive the file key are the one part of an encrypted
 * PDF that is guaranteed to be readable without the key: the specification
 * requires the /Encrypt dictionary to be a direct indirect object (never
 * inside an object stream), forbids encrypting the strings inside it, and
 * keeps the trailer /ID in plaintext. That makes a focused scan over the raw
 * bytes both legitimate and far simpler than routing the lookup back through
 * a parser that cannot read the file yet.
 */
final class EncryptionDictionary {

  /**
   * The file declares no /Encrypt reference at all.
   */
  public const REFERENCE_NONE = 'none';

  /**
   * The file references an /Encrypt object that it never defines.
   *
   * Nothing can be encrypted behind a reference that resolves to nothing,
   * so such a file is safe to parse despite carrying the flag.
   */
  public const REFERENCE_DANGLING = 'dangling';

  /**
   * The referenced /Encrypt object exists.
   *
   * If the dictionary could not be parsed even so, the document may well be
   * encrypted in a way this class failed to read, and must not be waved
   * through as though it were plain.
   */
  public const REFERENCE_PRESENT = 'present';

  /**
   * Crypt filter method used for streams (V2, AESV2, AESV3 or None).
   *
   * @var string
   */
  public string $streamMethod = 'V2';

  /**
   * Constructs an encryption dictionary.
   *
   * @param int $v
   *   The /V algorithm version.
   * @param int $r
   *   The /R security handler revision.
   * @param int $length
   *   The key length in bits.
   * @param string $o
   *   The /O owner password entry.
   * @param string $u
   *   The /U user password entry.
   * @param string $ue
   *   The /UE entry (revision 5 and 6 only).
   * @param int $p
   *   The /P permissions flags.
   * @param bool $encryptMetadata
   *   The /EncryptMetadata flag.
   * @param string $idFirst
   *   The first element of the trailer /ID array, raw bytes.
   */
  private function __construct(
    public readonly int $v,
    public readonly int $r,
    public readonly int $length,
    public readonly string $o,
    public readonly string $u,
    public readonly string $ue,
    public readonly int $p,
    public readonly bool $encryptMetadata,
    public readonly string $idFirst,
  ) {}

  /**
   * Builds an encryption dictionary from raw PDF bytes.
   *
   * @param string $pdf
   *   The complete PDF file contents.
   *
   * @return self|null
   *   The parsed dictionary, or NULL if the file is not encrypted or does
   *   not use the standard security handler.
   */
  public static function fromRawPdf(string $pdf): ?self {
    // Take the last /Encrypt reference: with incremental updates the most
    // recent trailer wins.
    if (!preg_match_all('/\/Encrypt\s+(\d+)\s+(\d+)\s+R/', $pdf, $refs, PREG_SET_ORDER)) {
      return NULL;
    }
    $ref = end($refs);
    $dict = self::readObject($pdf, (int) $ref[1], (int) $ref[2]);
    if ($dict === NULL) {
      return NULL;
    }

    // Read scalars from the top level only. A V4 dictionary nests a /CF
    // crypt filter that carries its own /Length, in bytes rather than bits,
    // and picking that up instead would derive a key of the wrong size.
    $top = self::stripNestedDictionaries($dict);

    // Only the standard security handler is supported. Public-key handlers
    // need a certificate, which is out of scope here.
    if (preg_match('/\/Filter\s*\/(\w+)/', $top, $m) && $m[1] !== 'Standard') {
      return NULL;
    }

    $v = self::readInt($top, 'V', 0);
    $r = self::readInt($top, 'R', 0);
    if ($r === 0) {
      return NULL;
    }

    $o = self::readString($top, 'O') ?? '';
    $u = self::readString($top, 'U') ?? '';
    if ($o === '' || $u === '') {
      return NULL;
    }

    $instance = new self(
      $v,
      $r,
      // /Length defaults to 40 bits; V5 always uses a 256-bit key.
      $v === 5 ? 256 : self::readInt($top, 'Length', 40),
      $o,
      $u,
      self::readString($top, 'UE') ?? '',
      self::readSignedInt($top, 'P'),
      !preg_match('/\/EncryptMetadata\s+false/i', $top),
      self::readFileId($pdf),
    );
    $instance->streamMethod = self::readStreamMethod($dict, $v);

    return $instance;
  }

  /**
   * Determines the crypt filter method applied to streams.
   *
   * @param string $dict
   *   The encryption dictionary text.
   * @param int $v
   *   The /V algorithm version.
   *
   * @return string
   *   One of 'V2', 'AESV2', 'AESV3' or 'None'.
   */
  private static function readStreamMethod(string $dict, int $v): string {
    // Before V4 there are no crypt filters; everything is RC4.
    if ($v < 4) {
      return 'V2';
    }

    // /StmF names the filter used for streams. /Identity means the streams
    // are left in the clear even though the document declares encryption.
    $stream_filter = 'Identity';
    if (preg_match('/\/StmF\s*\/(\w+)/', $dict, $m)) {
      $stream_filter = $m[1];
    }
    if ($stream_filter === 'Identity') {
      return 'None';
    }

    // Read the named filter's /CFM out of the /CF dictionary.
    $pattern = '/\/' . preg_quote($stream_filter, '/') . '\s*<<(.*?)>>/s';
    if (preg_match($pattern, $dict, $m) && preg_match('/\/CFM\s*\/(\w+)/', $m[1], $cfm)) {
      return $cfm[1];
    }

    return $v === 5 ? 'AESV3' : 'V2';
  }

  /**
   * Classifies a file's /Encrypt reference without parsing the dictionary.
   *
   * Lets a caller tell a meaningless encryption flag apart from one this
   * class simply could not read, which need opposite treatment: the first is
   * safe to parse, the second must keep failing loudly.
   *
   * @param string $pdf
   *   The complete PDF file contents.
   *
   * @return string
   *   One of the REFERENCE_* constants.
   */
  public static function referenceState(string $pdf): string {
    if (!preg_match_all('/\/Encrypt\s+(\d+)\s+(\d+)\s+R/', $pdf, $refs, PREG_SET_ORDER)) {
      return self::REFERENCE_NONE;
    }

    $ref = end($refs);

    return self::readObject($pdf, (int) $ref[1], (int) $ref[2]) === NULL
      ? self::REFERENCE_DANGLING
      : self::REFERENCE_PRESENT;
  }

  /**
   * Removes nested dictionaries so only top-level entries remain.
   *
   * Hexadecimal strings such as /O <ab12…> also open with an angle bracket,
   * so they are stepped over whole rather than treated as dictionary
   * delimiters.
   *
   * @param string $dict
   *   The dictionary text, including its outer delimiters.
   *
   * @return string
   *   The dictionary text with every nested dictionary removed.
   */
  private static function stripNestedDictionaries(string $dict): string {
    $out = '';
    $depth = 0;
    $length = strlen($dict);

    for ($i = 0; $i < $length; $i++) {
      $pair = substr($dict, $i, 2);

      if ($pair === '<<') {
        $depth++;
        $i++;
        continue;
      }
      if ($pair === '>>') {
        $depth--;
        $i++;
        continue;
      }

      // A lone '<' starts a hex string: copy it verbatim when it belongs to
      // the outer dictionary, otherwise discard it with its dictionary.
      if ($dict[$i] === '<') {
        $end = strpos($dict, '>', $i);
        if ($end === FALSE) {
          break;
        }
        if ($depth <= 1) {
          $out .= substr($dict, $i, $end - $i + 1);
        }
        $i = $end;
        continue;
      }

      if ($depth <= 1) {
        $out .= $dict[$i];
      }
    }

    return $out;
  }

  /**
   * Extracts the body of an indirect object.
   *
   * @param string $pdf
   *   The complete PDF file contents.
   * @param int $number
   *   The object number.
   * @param int $generation
   *   The generation number.
   *
   * @return string|null
   *   The object body, or NULL if it could not be located.
   */
  private static function readObject(string $pdf, int $number, int $generation): ?string {
    // Both numbers are typed int, so they cannot carry pattern syntax.
    // Leading zeros are accepted because writers emit them and pdfparser
    // skips them too (RawDataParser::getIndirectObject); rejecting them here
    // would make this class disagree with the parser about whether a
    // document is encrypted.
    $pattern = '/(?<![0-9])0*' . $number . '\s+0*' . $generation . '\s+obj\b(.*?)endobj/s';
    if (preg_match($pattern, $pdf, $m) === 1) {
      return $m[1];
    }
    return NULL;
  }

  /**
   * Reads the first element of the trailer /ID array.
   *
   * @param string $pdf
   *   The complete PDF file contents.
   *
   * @return string
   *   The identifier as raw bytes, or an empty string when absent.
   */
  private static function readFileId(string $pdf): string {
    if (!preg_match('/\/ID\s*\[(.*?)\]/s', $pdf, $m)) {
      return '';
    }
    $body = ltrim($m[1]);
    if (str_starts_with($body, '<')) {
      $end = strpos($body, '>');
      // An unterminated string is malformed; treat it as absent rather than
      // letting a FALSE offset silently produce a truncated identifier.
      if ($end === FALSE) {
        return '';
      }
      return self::hexToRaw(substr($body, 1, $end - 1));
    }
    if (str_starts_with($body, '(')) {
      return self::readLiteral($body, 0);
    }
    return '';
  }

  /**
   * Reads an integer entry from a dictionary.
   *
   * @param string $dict
   *   The dictionary text.
   * @param string $key
   *   The entry name, without the leading slash.
   * @param int $default
   *   The value to return when the entry is absent.
   *
   * @return int
   *   The entry value.
   */
  private static function readInt(string $dict, string $key, int $default): int {
    if (preg_match('/\/' . $key . '\s+(\d+)/', $dict, $m)) {
      return (int) $m[1];
    }
    return $default;
  }

  /**
   * Reads a possibly negative integer entry from a dictionary.
   *
   * The /P permissions entry is a signed 32-bit value and is almost always
   * negative, because the high bits are reserved and set.
   *
   * @param string $dict
   *   The dictionary text.
   * @param string $key
   *   The entry name, without the leading slash.
   *
   * @return int
   *   The entry value, or 0 when absent.
   */
  private static function readSignedInt(string $dict, string $key): int {
    if (preg_match('/\/' . $key . '\s+(-?\d+)/', $dict, $m)) {
      return (int) $m[1];
    }
    return 0;
  }

  /**
   * Reads a string entry from a dictionary, in hex or literal form.
   *
   * @param string $dict
   *   The dictionary text.
   * @param string $key
   *   The entry name, without the leading slash.
   *
   * @return string|null
   *   The decoded raw bytes, or NULL when the entry is absent.
   */
  private static function readString(string $dict, string $key): ?string {
    // Match the key only when it is not a prefix of a longer name, so that
    // /U does not match /UE.
    if (!preg_match('/\/' . $key . '(?![A-Za-z0-9])\s*/', $dict, $m, PREG_OFFSET_CAPTURE)) {
      return NULL;
    }
    $pos = $m[0][1] + strlen($m[0][0]);
    if (!isset($dict[$pos])) {
      return NULL;
    }

    if ($dict[$pos] === '<') {
      $end = strpos($dict, '>', $pos);
      if ($end === FALSE) {
        return NULL;
      }
      return self::hexToRaw(substr($dict, $pos + 1, $end - $pos - 1));
    }

    if ($dict[$pos] === '(') {
      return self::readLiteral($dict, $pos);
    }

    return NULL;
  }

  /**
   * Decodes a hexadecimal PDF string.
   *
   * @param string $hex
   *   The hexadecimal digits, possibly containing whitespace.
   *
   * @return string
   *   The decoded raw bytes.
   */
  private static function hexToRaw(string $hex): string {
    $hex = preg_replace('/[^0-9A-Fa-f]/', '', $hex) ?? '';
    // An odd number of digits is padded with a trailing zero.
    if (strlen($hex) % 2 === 1) {
      $hex .= '0';
    }
    return (string) hex2bin($hex);
  }

  /**
   * Decodes a literal PDF string starting at an opening parenthesis.
   *
   * @param string $text
   *   The text containing the string.
   * @param int $start
   *   The offset of the opening parenthesis.
   *
   * @return string
   *   The decoded raw bytes.
   */
  private static function readLiteral(string $text, int $start): string {
    $out = '';
    $depth = 0;
    $length = strlen($text);

    for ($i = $start; $i < $length; $i++) {
      $char = $text[$i];

      if ($char === '\\') {
        $next = $text[$i + 1] ?? '';
        $i++;
        $simple = ['n' => "\n", 'r' => "\r", 't' => "\t", 'b' => "\b", 'f' => "\f"];
        if (isset($simple[$next])) {
          $out .= $simple[$next];
        }
        elseif ($next >= '0' && $next <= '7') {
          // Octal escape of up to three digits.
          $octal = $next;
          while (strlen($octal) < 3 && isset($text[$i + 1]) && $text[$i + 1] >= '0' && $text[$i + 1] <= '7') {
            $octal .= $text[++$i];
          }
          $out .= chr(octdec($octal) % 256);
        }
        elseif ($next !== "\n" && $next !== "\r") {
          // A backslash before any other character keeps that character;
          // before a newline it is a line continuation and drops both.
          $out .= $next;
        }
        continue;
      }

      if ($char === '(') {
        $depth++;
        // The outermost parenthesis delimits the string rather than
        // belonging to it.
        if ($depth === 1) {
          continue;
        }
      }
      elseif ($char === ')') {
        $depth--;
        if ($depth === 0) {
          break;
        }
      }

      $out .= $char;
    }

    return $out;
  }

}

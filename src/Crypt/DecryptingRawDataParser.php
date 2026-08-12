<?php

namespace Ahmaadkhader\PdfToHtml\Crypt;

use Smalot\PdfParser\Config;
use Smalot\PdfParser\RawData\RawDataParser;

/**
 * A raw data parser that decrypts object streams as it reads them.
 *
 * Decryption has to happen on the raw stream bytes, before any /Filter such
 * as FlateDecode is applied, so the hook point is decodeStream(). The key is
 * derived per object, which means the object and generation numbers must be
 * known at that moment; getIndirectObject() is the only place holding them,
 * so it records the reference for the stream calls nested inside it.
 */
final class DecryptingRawDataParser extends RawDataParser {

  /**
   * References of the objects currently being read, innermost last.
   *
   * Reading one object can require reading another (resolving an indirect
   * /Filter or /Length, for example), so this is a stack rather than a
   * single value.
   *
   * @var string[]
   */
  private array $objectStack = [];

  /**
   * Constructs a decrypting raw data parser.
   *
   * @param \Ahmaadkhader\PdfToHtml\Crypt\StandardSecurityHandler $handler
   *   The security handler holding the derived file key.
   * @param array $cfg
   *   The raw parser configuration.
   * @param \Smalot\PdfParser\Config|null $config
   *   The parser configuration.
   */
  public function __construct(
    private readonly StandardSecurityHandler $handler,
    $cfg = [],
    ?Config $config = NULL,
  ) {
    parent::__construct($cfg, $config);
  }

  /**
   * {@inheritdoc}
   */
  protected function getIndirectObject(string $pdfData, array $xref, string $objRef, int $offset = 0, bool $decoding = TRUE): array {
    $this->objectStack[] = $objRef;
    try {
      return parent::getIndirectObject($pdfData, $xref, $objRef, $offset, $decoding);
    }
    finally {
      array_pop($this->objectStack);
    }
  }

  /**
   * {@inheritdoc}
   */
  protected function decodeStream(string $pdfData, array $xref, array $sdic, string $stream): array {
    $reference = end($this->objectStack);

    // Cross-reference streams hold the map needed to find every other
    // object, so they are never encrypted and must be passed through.
    if ($reference !== FALSE && !$this->isCrossReferenceStream($sdic)) {
      [$number, $generation] = array_pad(explode('_', $reference), 2, '0');
      $stream = $this->handler->decrypt($stream, (int) $number, (int) $generation);
    }

    return parent::decodeStream($pdfData, $xref, $sdic, $stream);
  }

  /**
   * Determines whether a stream dictionary describes a cross-reference table.
   *
   * @param array $sdic
   *   The stream's dictionary as produced by getRawObject().
   *
   * @return bool
   *   TRUE when the dictionary carries /Type /XRef.
   */
  private function isCrossReferenceStream(array $sdic): bool {
    foreach ($sdic as $index => $element) {
      if (($element[0] ?? NULL) === '/'
        && ($element[1] ?? NULL) === 'Type'
        && (($sdic[$index + 1][1] ?? NULL) === 'XRef')
      ) {
        return TRUE;
      }
    }

    return FALSE;
  }

}

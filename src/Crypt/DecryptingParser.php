<?php

namespace Ahmaadkhader\PdfToHtml\Crypt;

use Smalot\PdfParser\Config;
use Smalot\PdfParser\Parser;

/**
 * A parser that reads encrypted PDFs openable with an empty user password.
 *
 * Everything above the raw data layer (getText(), the DataTm font metadata,
 * the HTML builder) works unchanged once the streams arrive decrypted, so
 * this only swaps in a decrypting raw parser and stands the "secured PDF"
 * guard down. The guard is bypassed here because the content really is being
 * decrypted, which is not the case when the ignore_encryption option is used
 * on its own.
 */
final class DecryptingParser extends Parser {

  /**
   * Constructs a decrypting parser.
   *
   * @param \Ahmaadkhader\PdfToHtml\Crypt\StandardSecurityHandler $handler
   *   The security handler holding the derived file key.
   * @param array $cfg
   *   The raw parser configuration.
   * @param \Smalot\PdfParser\Config|null $config
   *   The parser configuration.
   */
  public function __construct(
    StandardSecurityHandler $handler,
    $cfg = [],
    ?Config $config = NULL,
  ) {
    parent::__construct($cfg, $config);

    // Refusing the file would defeat the point now that it can be read.
    $this->getConfig()->setIgnoreEncryption(TRUE);

    $this->rawDataParser = new DecryptingRawDataParser($handler, $cfg, $this->getConfig());
  }

}

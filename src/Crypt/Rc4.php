<?php

namespace Ahmaadkhader\PdfToHtml\Crypt;

/**
 * Minimal RC4 implementation.
 *
 * PDF revisions 2 to 4 encrypt with RC4, which modern OpenSSL builds no
 * longer ship, so openssl_decrypt() cannot be used for them. RC4 is
 * symmetric, so the same routine both encrypts and decrypts.
 *
 * This exists only to read files the PDF specification defines that way.
 * It is not a general-purpose cipher and must not be used to protect
 * anything: RC4 is broken and is here purely for backward compatibility.
 */
final class Rc4 {

  /**
   * Applies the RC4 keystream to the given data.
   *
   * @param string $key
   *   The raw encryption key.
   * @param string $data
   *   The data to transform.
   *
   * @return string
   *   The transformed data.
   */
  public static function apply(string $key, string $data): string {
    $key_length = strlen($key);
    if ($key_length === 0 || $data === '') {
      return $data;
    }

    // Key-scheduling algorithm.
    $state = range(0, 255);
    $j = 0;
    for ($i = 0; $i < 256; $i++) {
      $j = ($j + $state[$i] + ord($key[$i % $key_length])) % 256;
      [$state[$i], $state[$j]] = [$state[$j], $state[$i]];
    }

    // Pseudo-random generation algorithm.
    $out = '';
    $i = 0;
    $j = 0;
    $length = strlen($data);
    for ($k = 0; $k < $length; $k++) {
      $i = ($i + 1) % 256;
      $j = ($j + $state[$i]) % 256;
      [$state[$i], $state[$j]] = [$state[$j], $state[$i]];
      $out .= chr(ord($data[$k]) ^ $state[($state[$i] + $state[$j]) % 256]);
    }

    return $out;
  }

}

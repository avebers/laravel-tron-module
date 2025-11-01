<?php
// Based on furqansiddiqui/bip39-mnemonic-php - MIT License

declare(strict_types=1);

namespace Mollsoft\LaravelTronModule\Support\BIP39;

/**
 * Class Mnemonic
 */
readonly class Mnemonic
{
    public int $wordsCount;

    /**
     * @param string $language
     * @param array $words
     * @param array $wordsIndex
     * @param string $entropy
     */
    public function __construct(
        public string $language,
        #[\SensitiveParameter]
        public array  $words,
        public array  $wordsIndex,
        #[\SensitiveParameter]
        public string $entropy
    )
    {
        $this->wordsCount = count($this->words);
    }

    /**
     * @param string $passphrase
     * @param int $bytes
     * @return string
     */
    public function generateSeed(string $passphrase = "", int $bytes = 0): string
    {
        return hash_pbkdf2(
            "sha512",
            implode(" ", $this->words),
            "mnemonic" . $passphrase,
            2048,
            $bytes,
            true
        );
    }
}
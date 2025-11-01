<?php

namespace Mollsoft\LaravelTronModule\Concerns;

use Mollsoft\LaravelTronModule\Support\BIP39\BIP39;
use Mollsoft\LaravelTronModule\Support\BIP39\WordList;

trait Mnemonic
{
    public function mnemonicGenerate(int $wordCount = 15): array
    {
        $mnemonic = BIP39::fromRandom(
            wordList: WordList::getInstance(),
            wordCount: $wordCount
        );

        return $mnemonic->words;
    }

    public function mnemonicValidate(string|array $mnemonic): bool
    {
        if (!is_array($mnemonic)) {
            $mnemonic = explode(' ', $mnemonic);
        }

        try {
            BIP39::fromWords(
                words: $mnemonic,
                wordList: WordList::getInstance()
            );
        } catch (\Exception) {
            return false;
        }

        return true;
    }

    public function mnemonicSeed(string|array $mnemonic, string $passphrase = null): string
    {
        if (!is_array($mnemonic)) {
            $mnemonic = explode(' ', $mnemonic);
        }

        $mnemonic = BIP39::fromWords(
            words: $mnemonic,
            wordList: WordList::getInstance()
        );

        return bin2hex($mnemonic->generateSeed((string)$passphrase));
    }
}
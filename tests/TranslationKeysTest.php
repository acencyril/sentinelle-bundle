<?php

declare(strict_types=1);

namespace Acencyril\SentinelleBundle\Tests;

use PHPUnit\Framework\TestCase;

final class TranslationKeysTest extends TestCase
{
    /** @return array<string, string> */
    private static function texts(string $language): array
    {
        $texts = require \dirname(__DIR__).'/translations/sentinelle.'.$language.'.php';
        self::assertIsArray($texts);

        return $texts;
    }

    public function testEnglishAndFrenchHoldTheSameKeys(): void
    {
        $english = self::texts('en');
        $french = self::texts('fr');

        self::assertSame(
            [],
            array_values(array_diff(array_keys($english), array_keys($french))),
            'Keys present in English but missing in French',
        );
        self::assertSame(
            [],
            array_values(array_diff(array_keys($french), array_keys($english))),
            'Keys present in French but missing in English',
        );
    }

    public function testEachTextHasTheSamePlaceholdersInBothLanguages(): void
    {
        $english = self::texts('en');
        $french = self::texts('fr');

        foreach ($english as $key => $text) {
            self::assertArrayHasKey($key, $french);
            self::assertSame(
                self::placeholders($text),
                self::placeholders($french[$key]),
                \sprintf('Placeholders differ for "%s"', $key),
            );
        }
    }

    /** @return list<string> */
    private static function placeholders(string $text): array
    {
        preg_match_all('/%[a-z_]+%|\{[a-z_]+\}/', $text, $matches);
        $placeholders = $matches[0];
        sort($placeholders);

        return $placeholders;
    }
}

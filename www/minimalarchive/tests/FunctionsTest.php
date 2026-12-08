<?php

use PHPUnit\Framework\TestCase;

final class FunctionsTest extends TestCase
{
    public function testPutSuccess(): void
    {
        $message = "Good input ✨!";

        $this->expectOutputString("<aside class=\"notice success\">" . htmlspecialchars($message) . "</aside>", put_success($message));
    }

    public function testPutError(): void
    {
        $message = "Bad input 😢 <a href=\"/link\">html</a>!";

        $this->expectOutputString("<aside class=\"notice error\">" . htmlspecialchars($message) . "</aside>", put_error($message));
    }

    public function testSanitizeFilename(): void
    {
        $windows_reserved = [
            'CON',
            'PRN',
            'AUX',
            'NUL',
            'COM1',
            'COM2',
            'COM3',
            'COM4',
            'COM5',
            'COM6',
            'COM7',
            'COM8',
            'COM9',
            'LPT1',
            'LPT2',
            'LPT3',
            'LPT4',
            'LPT5',
            'LPT6',
            'LPT7',
            'LPT8',
            'LPT9',
        ];
        $bad_middle = [
            'file:name',
            'file*name',
            'file?name',
            'file"name',
            'file<name',
            'file>name',
            'file|name',
            'file/name',
            'file\\name',
            'file(name)',
            'file&name',
            'file;name',
            "file'name"
        ];
        $bad_first_or_last = [
            'filename ',
            '$filename',
            'filename.',
        ];
        $ok_names = [
            'file.name',
            'file4name',
            'file name',
            '✨💥✨',
            'a-b.png',
            'a,b.png',
            'a-b,c.png',
            '-21.1858212,165.0855024.png',
            '21.1858212,165.0855024.png',
        ];
        foreach ($windows_reserved as $filename) {
            $this->assertSame("_$filename", sanitize_filename($filename));
        }
        foreach ($bad_middle as $filename) {
            $this->assertSame('file-name', sanitize_filename($filename));
        }
        foreach ($bad_first_or_last as $filename) {
            $this->assertSame('filename', sanitize_filename($filename));
        }
        foreach ($ok_names as $filename) {
            $this->assertSame($filename, sanitize_filename($filename));
        }
    }

    public function testSanitizeHtml(): void
    {
        $this->assertSame(
            '<p>hi <strong>there</strong></p>',
            sanitize_html('<p onclick="alert(1)">hi <strong>there</strong></p>')
        );
        $this->assertSame('', sanitize_html('<script>alert(1)</script>'));
        $this->assertSame('text', sanitize_html('<img src=x onerror=alert(1)>text'));
        $this->assertSame('safe', sanitize_html('<iframe src="//evil"></iframe>safe'));
        $this->assertSame('<p>styled</p>', sanitize_html('<p style="color:red">styled</p>'));
    }

    public function testSanitizeHexColor(): void
    {
        $this->assertSame('#fff', sanitize_hex_color('#fff'));
        $this->assertSame('#abcdef', sanitize_hex_color('#abcdef'));
        $this->assertSame('#12345678', sanitize_hex_color('#12345678'));
        $this->assertSame('#c0c0c0', sanitize_hex_color('red'));
        $this->assertSame('#c0c0c0', sanitize_hex_color('#12'));
        $this->assertSame('#c0c0c0', sanitize_hex_color('#gggggg'));
    }

    public function testSanitizeFontFamily(): void
    {
        $this->assertSame('Arial, sans-serif', sanitize_font_family('Arial, sans-serif'));
        $this->assertSame(default_font_family(), sanitize_font_family('Arial; background:url(x)'));
        $this->assertSame(default_font_family(), sanitize_font_family('<script>'));
    }

    public function testSanitizeImageFolder(): void
    {
        $this->assertSame('images', sanitize_image_folder('images'));
        $this->assertSame('a b/c-d', sanitize_image_folder('a b/c-d'));
        $this->assertSame('images', sanitize_image_folder('../etc'));
        $this->assertSame('images', sanitize_image_folder('a/../../b'));
        $this->assertSame('images', sanitize_image_folder('/abs/path'));
        $this->assertSame('images', sanitize_image_folder('C:evil'));
        $this->assertSame('images', sanitize_image_folder(''));
    }

    public function testFirstFontFamily(): void
    {
        $this->assertSame('Arial', first_font_family('Arial, "Helvetica Neue", sans-serif'));
        $this->assertSame('Fira Code', first_font_family('"Fira Code", monospace'));
        $this->assertSame('', first_font_family(''));
    }

    public function testGetFontStyleIsValidCss(): void
    {
        $css = getFontStyle(['name' => 'Fira Code', 'path' => '/assets/fonts/f.woff2', 'type' => 'woff2']);
        $this->assertSame(
            "@font-face { font-family: 'Fira Code'; src: url('/assets/fonts/f.woff2') format('woff2'); }",
            $css
        );
    }

    public function testConvertImageToWebp(): void
    {
        if (!extension_loaded('gd') || !function_exists('imagewebp') || !function_exists('imagepng')) {
            $this->markTestSkipped('GD with WebP support is required.');
        }

        $src = __DIR__ . '/tmp-test-' . bin2hex(random_bytes(4)) . '.png';
        $dst = __DIR__ . '/tmp-test-' . bin2hex(random_bytes(4)) . '.webp';

        try {
            $image = imagecreatetruecolor(10, 10);
            imagefill($image, 0, 0, imagecolorallocate($image, 10, 20, 30));
            imagepng($image, $src);
            unset($image);

            $this->assertTrue(convert_image_to_webp($src, $dst));
            $this->assertFileExists($dst);
            $this->assertSame('image/webp', mime_content_type($dst));
        } finally {
            @unlink($src);
            @unlink($dst);
        }
    }

    public function testCreateThumbnailDownscales(): void
    {
        if (!extension_loaded('gd') || !function_exists('imagewebp') || !function_exists('imagepng')) {
            $this->markTestSkipped('GD with WebP support is required.');
        }

        $src = __DIR__ . '/tmp-thumb-' . bin2hex(random_bytes(4)) . '.png';
        $dst = __DIR__ . '/tmp-thumb-' . bin2hex(random_bytes(4)) . '.webp';

        try {
            $image = imagecreatetruecolor(100, 50);
            imagefill($image, 0, 0, imagecolorallocate($image, 10, 20, 30));
            imagepng($image, $src);
            unset($image);

            $this->assertTrue(create_thumbnail($src, $dst, 20));
            $this->assertFileExists($dst);
            $this->assertSame('image/webp', mime_content_type($dst));
            $size = getimagesize($dst);
            $this->assertSame(20, $size[0]);
            $this->assertSame(10, $size[1]);
        } finally {
            @unlink($src);
            @unlink($dst);
        }
    }

    public function testImageFolderRelative(): void
    {
        $this->assertSame('images', image_folder_relative('images'));
        $this->assertSame('nested/images', image_folder_relative('/nested/images/'));
        $this->assertSame('images', image_folder_relative(ROOT_FOLDER . DS . 'images'));
    }

    public function testOrderImagesByNames(): void
    {
        $images = ['b.jpg', 'a.jpg', 'c.jpg', 'd.jpg'];
        $ordered = order_images_by_names($images, ['c.jpg', 'a.jpg']);

        $this->assertSame(['c.jpg', 'a.jpg', 'b.jpg', 'd.jpg'], $ordered);
    }

    public function testOrderImagesByNamesDecodesEscapedNames(): void
    {
        $images = ['a&amp;b.jpg', 'z.jpg'];
        $ordered = order_images_by_names($images, ['a&b.jpg']);

        $this->assertSame(['a&amp;b.jpg', 'z.jpg'], $ordered);
    }

    public function testImageOrderRoundTrip(): void
    {
        $folder = ROOT_FOLDER . DS . 'tests-order-' . bin2hex(random_bytes(4));
        @mkdir($folder, 0755, true);

        try {
            $this->assertSame([], get_image_order($folder));

            $this->assertTrue(save_image_order($folder, ['c.jpg', '../a.jpg', 'b.jpg', 'c.jpg']));
            $this->assertSame(['c.jpg', 'a.jpg', 'b.jpg'], get_image_order($folder));

            delete_image_order($folder);
            $this->assertSame([], get_image_order($folder));
        } finally {
            delete_image_order($folder);
            @rmdir($folder);
        }
    }

    public function testGetImagesInFolderCustomOrder(): void
    {
        $folder = ROOT_FOLDER . DS . 'tests-custom-' . bin2hex(random_bytes(4));
        @mkdir($folder, 0755, true);
        file_put_contents($folder . DS . 'a.jpg', '');
        file_put_contents($folder . DS . 'b.jpg', '');
        file_put_contents($folder . DS . 'c.jpg', '');

        try {
            $this->assertSame(['a.jpg', 'b.jpg', 'c.jpg'], getImagesInFolder($folder, 'asc'));

            save_image_order($folder, ['c.jpg', 'a.jpg']);
            $this->assertSame(['c.jpg', 'a.jpg', 'b.jpg'], getImagesInFolder($folder, 'custom'));

            // Files added through the app invalidate the manifest; unknown/new
            // files are appended alphabetically after the saved ones.
            file_put_contents($folder . DS . 'd.jpg', '');
            invalidate_image_manifest($folder);
            $this->assertSame(['c.jpg', 'a.jpg', 'b.jpg', 'd.jpg'], getImagesInFolder($folder, 'custom'));
        } finally {
            invalidate_image_manifest($folder);
            delete_image_order($folder);
            foreach (['a.jpg', 'b.jpg', 'c.jpg', 'd.jpg'] as $name) {
                @unlink($folder . DS . $name);
            }
            @rmdir($folder);
        }
    }

    public function testImageManifestCacheAndInvalidation(): void
    {        $basename = 'tests-manifest-' . bin2hex(random_bytes(4));
        $folder = ROOT_FOLDER . DS . $basename;
        @mkdir($folder, 0755, true);
        file_put_contents($folder . DS . 'b.jpg', '');
        file_put_contents($folder . DS . 'a.jpg', '');

        try {
            $first = get_images_in_folder_cached($folder, ['jpg']);
            $this->assertSame(['a.jpg', 'b.jpg'], $first);
            $this->assertFileExists(image_manifest_path($folder));

            file_put_contents($folder . DS . 'c.jpg', '');
            invalidate_image_manifest($folder);
            $this->assertFileDoesNotExist(image_manifest_path($folder));

            $second = get_images_in_folder_cached($folder, ['jpg']);
            $this->assertSame(['a.jpg', 'b.jpg', 'c.jpg'], $second);
        } finally {
            invalidate_image_manifest($folder);
            delete_image_order($folder);
            @unlink($folder . DS . 'a.jpg');
            @unlink($folder . DS . 'b.jpg');
            @unlink($folder . DS . 'c.jpg');
            @rmdir($folder);
        }
    }

    public function testRemovePathDeletesNestedDirectoriesWithoutWarnings(): void
    {
        $folder = ROOT_FOLDER . DS . 'tests-remove-' . bin2hex(random_bytes(4));
        $nested = $folder . DS . 'manifests';
        @mkdir($nested, 0755, true);
        file_put_contents($nested . DS . 'cache.json', '{}');
        file_put_contents($folder . DS . 'file.txt', 'x');

        $warnings = [];
        set_error_handler(function (int $errno, string $errstr) use (&$warnings): bool {
            $warnings[] = $errstr;
            return true;
        });

        try {
            $this->assertTrue(remove_path($folder));
            $this->assertFalse(file_exists($folder));
            $this->assertSame([], $warnings);
        } finally {
            restore_error_handler();
            remove_path($folder);
        }
    }
}

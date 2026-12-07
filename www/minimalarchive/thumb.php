<?php
if (!defined('minimalarchive')) {
    require_once __DIR__ . '/engine/constants.php';
    require_once __DIR__ . '/engine/functions.php';
}

$file = (string) ($_GET['file'] ?? '');
$width = (int) ($_GET['w'] ?? 0);

$allowedExtensions = ['gif', 'jpg', 'jpeg', 'png', 'webp', 'avif', 'bmp'];
$extension = strtolower(pathinfo($file, PATHINFO_EXTENSION));

if (
    $file === ''
    || $file !== basename($file)
    || str_contains($file, "\0")
    || !in_array($extension, $allowedExtensions, true)
) {
    http_response_code(404);
    exit();
}

if (!in_array($width, THUMBNAIL_WIDTHS, true)) {
    http_response_code(400);
    exit();
}

$meta = has_meta() ? textFileToArray(DEFAULT_METAFILE) : [];
$folder = sanitize_image_folder($meta['imagesfolder'] ?? null);
$relative = image_folder_relative($folder);
$imageDirectory = $relative === ''
    ? ROOT_FOLDER
    : ROOT_FOLDER . DS . str_replace('/', DS, $relative);
$source = image_source_path($folder, $file);

$realSource = realpath($source);
$realDirectory = realpath($imageDirectory);
if (
    !$realSource
    || !$realDirectory
    || !is_file($realSource)
    || !str_starts_with($realSource, $realDirectory . DS)
) {
    http_response_code(404);
    exit();
}

$mime = mime_content_type($realSource) ?: 'application/octet-stream';
if (!str_starts_with($mime, 'image/')) {
    http_response_code(404);
    exit();
}

$cacheDirectory = THUMBNAIL_CACHE_FOLDER;
$cacheKey = sha1(
    $relative . '|' . $file . '|' . @filemtime($realSource) . '|' . @filesize($realSource) . '|' . $width
);
$cacheFile = $cacheDirectory . DS . $cacheKey . '.webp';

if (!is_file($cacheFile) || filesize($cacheFile) === 0) {
    if (
        !is_dir($cacheDirectory)
        && !@mkdir($cacheDirectory, 0755, true)
        && !is_dir($cacheDirectory)
    ) {
        header('Content-Type: ' . $mime);
        header('Cache-Control: public, max-age=86400');
        header('Content-Length: ' . filesize($realSource));
        readfile($realSource);
        exit();
    }

    if (!create_thumbnail($realSource, $cacheFile, $width)) {
        // Conversion unavailable (or the original is already small): serve it.
        header('Content-Type: ' . $mime);
        header('Cache-Control: public, max-age=86400');
        header('Content-Length: ' . filesize($realSource));
        readfile($realSource);
        exit();
    }
}

header('Content-Type: image/webp');
header('Cache-Control: public, max-age=31536000, immutable');
header('X-Content-Type-Options: nosniff');
header('Content-Length: ' . filesize($cacheFile));
readfile($cacheFile);

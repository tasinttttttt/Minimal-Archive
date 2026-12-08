<?php
if (!defined('minimalarchive') || !is_installed()) {
    redirect('/');
}
if (!has_meta()) {
    redirect('/install');
}
if (!isset($_POST['csrf_token'])) {
    create_token();
} else {
    if (!check_token($_POST['csrf_token'], 'edit')) {
        create_token();
    }
}

$clientIp = $_SERVER['REMOTE_ADDR'] ?? null;
if ($clientIp) {
    $clientIp = normalize_ip($clientIp);
}

$rate_limit_error = null;
if (isset($_POST['email'])) {
    try {
        check_rate_limit($_POST['email'], $clientIp);
    } catch (\Exception $e) {
        $rate_limit_error = translate('rate_limited');
    }
}

$error = "";
$access_granted = false;
if (isset($_SESSION['id']) && validate_session($_SESSION['id'], 'id')) {
    $access_granted = true;
} else {
    if (isset($_SESSION['id'])) {
        // Stale session: clear it so the login form starts clean.
        invalidate_sessions();
        session_start();
    }
    if (isset($_POST['email'], $_POST['password'])) {
        if ($rate_limit_error) {
            $error = $rate_limit_error;
        } else {
            try {
                if (login($clientIp) === true) {
                    $access_granted = true;
                } else {
                    $error = translate('bad_credentials');
                }
            } catch (\Exception $e) {
                $error = translate('bad_credentials');
            }
        }
    }
}
unset($_POST);
?>

<?php if (false === $access_granted): ?>
    <!DOCTYPE html>
    <html>

    <head>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
        <meta name="robots" content="noindex, nofollow">
        <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
        <title><?= translate('editor_title') ?></title>
        <?php
        if ($font = getFontByName("Arcadia Textbook")) {
            echo "<style>" . getFontStyle($font) . "</style>";
        }
        ?>
        <link rel="stylesheet" href="<?= url('assets/css/install.css') ?>">
    </head>

    <body>
        <main>
            <?php
            if (strlen($error)) {
                put_error($error);
            }
            ?>
            <section class="Form">
                <form class="pure-form pure-form-stacked" action="<?= url('/edit') ?>" method="post" accept-charset="utf-8">
                    <fieldset>
                        <legend><?= translate('editor_title') ?></legend>
                        <div class="pure-control-group">
                            <label for="email"><?= translate('email_address') ?> *</label>
                            <input id="email" type="email" placeholder="<?= translate('email_address') ?>" required="true"
                                name="email" autofocus="true" autocomplete="on">
                        </div>

                        <div class="pure-control-group">
                            <label for="password"><?= translate('password') ?> *</label>
                            <input id="password" type="password" placeholder="<?= translate('password') ?>" required="true"
                                name="password">
                        </div>

                        <input type="hidden" name="csrf_token" value="<?= get_token('edit') ?>" />
                        <button type="submit" class="pure-button pure-button-primary"><?= translate('confirm') ?></button>
                    </fieldset>
                </form>
            </section>
        </main>
        <footer>
            <section class="note">
            </section>
        </footer>
    </body>

    </html>
<?php endif; ?>

<?php
if ($access_granted):
?>
    <?php
    $meta = textFileToArray(ROOT_FOLDER . DS . 'meta.txt');
    $imagesdir = array_key_exists('imagesfolder', $meta) ? sanitize_image_folder($meta['imagesfolder']) : null;
    $title = array_key_exists('title', $meta) ? $meta['title'] : '';
    $description = array_key_exists('description', $meta) ? $meta['description'] : '';
    $socialimage = array_key_exists('socialimage', $meta) && $meta['socialimage'] ? 'assets/images/' . $meta['socialimage'] : '';
    $favicon = array_key_exists('favicon', $meta) && $meta['favicon'] ? 'assets/images/' . $meta['favicon'] : '';
    $note = array_key_exists('note', $meta) ? sanitize_html(html_entity_decode($meta['note'], ENT_QUOTES | ENT_HTML5, 'UTF-8')) : '';
    $bgcolor = array_key_exists('bgcolor', $meta) && $meta['bgcolor'] ? sanitize_hex_color($meta['bgcolor'], '#c0c0c0') : '#c0c0c0';
    $textcolor = array_key_exists('textcolor', $meta) && $meta['textcolor'] ? sanitize_hex_color($meta['textcolor'], '#333') : '#333';
    $fontfamily = array_key_exists('fontfamily', $meta) && $meta['fontfamily'] ? sanitize_font_family($meta['fontfamily']) : default_font_family();
    $sortorder = array_key_exists('sortorder', $meta) && in_array($meta['sortorder'], ['asc', 'desc', 'custom'], true) ? $meta['sortorder'] : 'asc';
    $fonts = getFontsInFolder('assets/fonts');

    $error = null;
    try {
        $images = getImagesInFolder($imagesdir, $sortorder);
    } catch (Exception $e) {
        $error = translate($e->getMessage(), $imagesdir);
    }
    ?>
    <!DOCTYPE html>
    <html>

    <head>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
        <title>Edit - <?= $title; ?></title>
        <meta name="color-scheme" content="light only">
        <meta name="robots" content="noindex, nofollow">
        <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
        <?php if ($favicon): ?>
        <link rel="icon" type="image/png" href="<?= url($favicon) ?>" />
        <?php endif; ?>
        <link rel="stylesheet" href="<?= url('assets/css/edit.css') ?>" type="text/css" media="screen" />
        <?php
        if ($fonts && count($fonts)) {
            echo "<style>" . getFontsStylesheet($fonts) . "</style>";
        }
        ?>
        <?php
        echo "<style>
                body {
                    background-color: $bgcolor;
                    color: $textcolor;
                    font-family: $fontfamily;
                }
                </style>";
        ?>
    </head>

    <body>
        <?php
        if ($error && strlen($error)) {
            put_error($error);
        } else {
        ?>

            <div id="drop-area">
                <span class="drop-message"><?= translate('edit_dragzone') ?></span>
                <form>
                    <input type="hidden" name="csrf_token" value="<?= get_token('upload') ?>" />
                </form>
            </div>

            <aside class="modal">
                <label class="modal__bg" for="modal-1"></label>
                <div class="modal__inner">
                    <label class="modal__close" for="modal-1"></label>
                    <h1><?= translate('edit_mode_welcome') ?></h1>
                    <p>
                    <ul>
                        <li>
                            <div class="icon">📝</div>
                            <div><?= translate('welcome_edit_notice') ?>
                                <div>
                        </li>
                        <li>
                            <div class="icon">🖼</div>
                            <div><?= translate('welcome_add_image_notice') ?>
                                <div>
                        </li>
                        <li>
                            <div class="icon">🔁</div>
                            <div><?= translate('welcome_reorder_notice') ?>
                                <div>
                        </li>
                    </ul>

                    <br />
                    </p>
                </div>
            </aside>

            <input type="checkbox" class="controls__toggle" id="toggle" />
            <label for="toggle">
                <div class="controls__mobile-toggle">
                    <div class="pure-button controls__mobile-toggle--open">⚙️ <?= translate('controls_open') ?></div>
                    <div class="pure-button controls__mobile-toggle--close">⚙️ <?= translate('controls_close') ?></div>
                </div>
            </label>
            <aside class="controls">
                <div class="controls__title"><?= translate('editor_title') ?></div>
                <!-- Buttons -->
                <div class="controls__buttons">
                    <div class="editbutton upload">
                        <div class="editbutton__icon">
                            <span class="icon">⏫</span>
                        </div>
                        <div class="editbutton__content">
                            <input type="hidden" name="csrf_token" value="<?= get_token('upload') ?>" />
                            <div class="editbutton__label">
                                <span><?= translate('add_images') ?></span>
                            </div>
                            <input id="file-input" type="file" name="image_upload" multiple accept='image/*' />
                        </div>
                    </div>

                    <div class="editbutton bgcolor">
                        <div class="editbutton__icon">
                            <span class="icon">🌄</span>
                        </div>
                        <div class="editbutton__content">
                            <div class="editbutton__label">
                                <span><?= translate('background_color') ?></span>
                            </div>
                            <div class="editbutton__submenu">
                                <input type="color" id="bg_color" name="bg_color" value="<?= $bgcolor ?>"><label
                                    for="bg_color"><?= $bgcolor ?></label>
                            </div>
                        </div>
                    </div>

                    <div class="editbutton text">
                        <div class="editbutton__icon">
                            <span class="icon">🔤</span>
                        </div>
                        <div class="editbutton__content">
                            <div class="editbutton__label">
                                <span><?= translate('font_family') ?></span>
                            </div>
                            <div class="editbutton__submenu">
                                <div>
                                    <input type="color" id="text_color" name="text_color" value="<?= $textcolor ?>"><label
                                        for="text_color"><?= $textcolor ?></label>
                                </div>
                                <div>
                                    <select name="font_family" id="font_family">
                                        <?php
                                        $i = -1;
                                        while (++$i < count($fonts)) {
                                            $selected = $fontfamily == $fonts[$i]['name'];
                                            echo "<option value='" . $fonts[$i]['name'] . "' " . ($selected ? "selected='selected'" : '') . ">" . $fonts[$i]['name'] . "</option>";
                                        } ?>
                                    </select>
                                </div>
                            </div>
                        </div>
                    </div>

                    <div class="editbutton sort">
                        <div class="editbutton__icon">
                            <span class="icon">🔃</span>
                        </div>
                        <div class="editbutton__content">
                            <div class="editbutton__label">
                                <span><?= translate('sort_order') ?></span>
                            </div>
                            <div class="editbutton__submenu">
                                <div>
                                    <select name="sort_order" id="sort_order">
                                        <option value="asc" <?= $sortorder === 'asc' ? "selected='selected'" : '' ?>><?= translate('sort_ascending') ?></option>
                                        <option value="desc" <?= $sortorder === 'desc' ? "selected='selected'" : '' ?>><?= translate('sort_descending') ?></option>
                                        <option value="custom" <?= $sortorder === 'custom' ? "selected='selected'" : '' ?>><?= translate('sort_custom') ?></option>
                                    </select>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
                <!-- /Buttons -->

                <div class="controls__footer">
                    <div class="controls__footer__note">
                        <span><?= translate('tip') ?>: </span><?= translate('instructions_add_pic') ?>
                    </div>
                    <div class="controls__footer__buttons">
                        <button id="savebtn" class="editbutton save">
                            <div class="editbutton__icon">
                                <span class="icon">✍️</span>
                            </div>
                            <div class="editbutton__content">
                                <input type="hidden" name="csrf_token" value="<?= get_token('save') ?>" />
                                <div class="editbutton__label">
                                    <span><?= translate('save') ?></span>
                                </div>
                            </div>

                        </button>

                        <button id="cancelbtn" class="editbutton cancel">
                            <div class="editbutton__icon">
                                <span class="icon">🙅</span>
                            </div>
                            <div class="editbutton__content">
                                <div class="editbutton__label">
                                    <span><?= translate('cancel') ?></span>
                                </div>
                            </div>
                        </button>

                        <button id="previewbtn" class="editbutton preview">
                            <div class="editbutton__icon">
                                <span class="icon">🏃</span>
                            </div>
                            <div class="editbutton__content">
                                <div class="editbutton__label">
                                    <span><?= translate('exit') ?></span>
                                </div>
                            </div>
                        </button>
                    </div>
                </div>
            </aside>
            <main>

                <header>
                    <section class="title" contenteditable='true'><?= $title ?></section>
                </header>

                <section class="Gallery">
                    <?php
                    foreach ($images as $image) {
                        $rawImage = htmlspecialchars_decode($image, ENT_QUOTES);
                        $safeImage = htmlspecialchars($rawImage, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                        $thumbnail = image_thumbnail_url($imagesdir, $rawImage, 800);
                        $srcset = image_preview_srcset($imagesdir, $rawImage);
                        $fullImage = image_full_url($imagesdir, $rawImage);
                        $output = "<div class='Image'>";
                        $output .= "<div class='Image__container'>";
                        $output .= "<img class='lazy miniarch' src='" . url('assets/css/loading.gif') . "' data-src='" . $thumbnail . "'"
                            . ($srcset ? " data-srcset='" . $srcset . "' data-sizes='(min-width: 1280px) 10vw, (min-width: 720px) 20vw, 100vw'" : '')
                            . " data-full='" . $fullImage . "' data-filename='" . $safeImage . "' title='" . $safeImage . "'/>";
                        $output .= "</div>";
                        $output .= "<div class='Image__caption'><span contenteditable='true'>" . htmlspecialchars(pathinfo($rawImage, PATHINFO_FILENAME), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . "</span></div>";
                        $output .= "</div>";
                        echo $output;
                    } ?>
                </section>

                <footer>
                    <section class="note" contenteditable='true'>
                        <?= $note ?>
                    </section>
                </footer>
            </main>
        <?php
        }
        ?>
        <script src="<?= url('assets/js/edit.js') ?>"></script>
    </body>

    </html>
<?php endif; ?>
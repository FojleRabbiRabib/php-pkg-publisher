<?php

/**
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Fojle Rabbi (Rabib)
 *
 * Where the webhook receiver (`sync.php`, beside this file) keeps its two paths: the nudge
 * directory it shares with the publisher, and the file that holds the webhook secret. The deploy
 * installs this file from the signed tag, owned by root. It is a `.php` file so that the docroot
 * rules answer a direct request for it with a 404 and its paths are never served as text.
 */

declare(strict_types=1);

return [
    'nudge_dir' => '/var/lib/php-pkg-publisher/nudge',
    'secret_file' => '/etc/php-pkg-publisher-webhook/secret',
];

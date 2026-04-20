<?php
declare(strict_types=1);
// exit('');

date_default_timezone_set('Asia/Jakarta');

/*
 |--------------------------------------------------------------------------
 | Configuration
 |--------------------------------------------------------------------------
 */
$REPORT_PASSWORD = 'pausi71';
$DB_FILE = __DIR__ . DIRECTORY_SEPARATOR . 'database7381094.db';
$LINKS = [
    'https://www.google.com/search?q=rev+ip+site%3Areverseipdomain.com',
    'https://www.google.com/search?q=reverse+ip+to+domains+reverseipdomain.com',
    'https://www.google.com/search?q=rev+ip+reverseipdomain.com',
    'https://www.google.com/search?q=reverse+ip+reverseipdomain.com',
    'https://www.google.com/search?q=reverse+ip+lookup+reverseipdomain.com',
    'https://www.google.com/search?q=ip+to+domains+reverseipdomain.com',
    'https://www.google.com/search?q=domains+on+same+ip+reverseipdomain.com',
    'https://www.google.com/search?q=check+domains+on+ip+reverseipdomain.com',
    // 'https://admin.reverseipdomain.com/cam/cam/',
    // Tambahkan link lain di sini...
];

/*
 |--------------------------------------------------------------------------
 | Common helpers
 |--------------------------------------------------------------------------
 */
function sendCorsHeaders(): void
{
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
    header('Access-Control-Max-Age: 86400');
}

function jsonResponse(array $payload, int $statusCode = 200): void
{
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function getClientIp(?array $payload = null): string
{
    $candidates = [];

    if (!empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
        $candidates[] = trim((string) $_SERVER['HTTP_CF_CONNECTING_IP']);
    }

    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $parts = explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']);
        foreach ($parts as $part) {
            $candidates[] = trim($part);
        }
    }

    if (!empty($_SERVER['REMOTE_ADDR'])) {
        $candidates[] = trim((string) $_SERVER['REMOTE_ADDR']);
    }

    if ($payload !== null && !empty($payload['ip'])) {
        $candidates[] = trim((string) $payload['ip']);
    }

    foreach ($candidates as $candidate) {
        if ($candidate !== '' && filter_var($candidate, FILTER_VALIDATE_IP)) {
            return $candidate;
        }
    }

    return '0.0.0.0';
}

function getUserAgent(?array $payload = null): string
{
    if (isset($_GET['user_agent']) && trim((string) $_GET['user_agent']) !== '') {
        return trim((string) $_GET['user_agent']);
    }

    if ($payload !== null && isset($payload['user_agent']) && trim((string) $payload['user_agent']) !== '') {
        return trim((string) $payload['user_agent']);
    }

    return trim((string) ($_SERVER['HTTP_USER_AGENT'] ?? 'unknown')) ?: 'unknown';
}

function getRequestReferer(): ?string
{
    $referer = trim((string) ($_SERVER['HTTP_REFERER'] ?? ''));
    return $referer !== '' ? $referer : null;
}

function getDb(string $dbFile): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $pdo = new PDO('sqlite:' . $dbFile);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('PRAGMA journal_mode = WAL;');
    $pdo->exec('PRAGMA foreign_keys = ON;');
    $pdo->exec('PRAGMA busy_timeout = 5000;');

    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            date TEXT NOT NULL,
            referer TEXT NULL,
            total_visits INTEGER NOT NULL DEFAULT 0,
            total_redirects INTEGER NOT NULL DEFAULT 0,
            UNIQUE(ip, date)
        )'
    );

    $userColumns = $pdo->query('PRAGMA table_info(users)')->fetchAll();
    $hasRefererColumn = false;
    foreach ($userColumns as $column) {
        if (($column['name'] ?? null) === 'referer') {
            $hasRefererColumn = true;
            break;
        }
    }

    if (!$hasRefererColumn) {
        $pdo->exec('ALTER TABLE users ADD COLUMN referer TEXT NULL');
    }

    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS redirects_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            link TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            user_agent TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )'
    );

    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_users_date ON users(date)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_users_ip_date ON users(ip, date)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_redirects_timestamp ON redirects_log(timestamp)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_redirects_user_id ON redirects_log(user_id)');

    return $pdo;
}

function findUserByIpDate(PDO $pdo, string $ip, string $date): ?array
{
    $stmt = $pdo->prepare('SELECT * FROM users WHERE ip = :ip AND date = :date LIMIT 1');
    $stmt->execute([':ip' => $ip, ':date' => $date]);
    $row = $stmt->fetch();

    return $row ?: null;
}

function ensureUserRow(PDO $pdo, string $ip, string $date, ?string $referer = null): array
{
    $user = findUserByIpDate($pdo, $ip, $date);
    if ($user !== null) {
        return $user;
    }

    $stmt = $pdo->prepare(
        'INSERT INTO users (ip, date, referer, total_visits, total_redirects)
         VALUES (:ip, :date, :referer, 0, 0)'
    );
    $stmt->execute([
        ':ip' => $ip,
        ':date' => $date,
        ':referer' => $referer,
    ]);

    return findUserByIpDate($pdo, $ip, $date) ?? [
        'id' => (int) $pdo->lastInsertId(),
        'ip' => $ip,
        'date' => $date,
        'referer' => $referer,
        'total_visits' => 0,
        'total_redirects' => 0,
    ];
}

function chooseRandomLink(array $links): string
{
    if (empty($links)) {
        throw new RuntimeException('List links kosong.');
    }

    return $links[array_rand($links)];
}

/*
 |--------------------------------------------------------------------------
 | Start request
 |--------------------------------------------------------------------------
 */
sendCorsHeaders();

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

$pdo = getDb($DB_FILE);
$today = date('Y-m-d');
$yesterday = date('Y-m-d', strtotime('-1 day'));

/*
 |--------------------------------------------------------------------------
 | Endpoint: ?post
 | Mencatat redirect. Kunjungan/total_visits dicatat di default endpoint.
 |--------------------------------------------------------------------------
 */
if (isset($_GET['post'])) {
    if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
        jsonResponse([
            'success' => false,
            'message' => 'Gunakan method GET untuk endpoint ?post'
        ], 405);
    }

    $payload = $_GET;
    $ip = getClientIp($payload);
    $userAgent = getUserAgent($payload);

    try {
        $pdo->beginTransaction();

        $user = findUserByIpDate($pdo, $ip, $today);
        if ($user === null) {
            throw new RuntimeException('User visit belum terdaftar untuk hari ini.');
        }

        $alreadyRedirectedToday = ((int) $user['total_redirects']) > 0;
        $redirectLink = null;

        if (!$alreadyRedirectedToday) {
            $redirectLink = chooseRandomLink($LINKS);

            $stmtRedirect = $pdo->prepare(
                'UPDATE users
                 SET total_redirects = total_redirects + 1
                 WHERE id = :id'
            );
            $stmtRedirect->execute([':id' => (int) $user['id']]);

            $stmtLog = $pdo->prepare(
                'INSERT INTO redirects_log (user_id, ip, link, timestamp, user_agent)
                 VALUES (:user_id, :ip, :link, :timestamp, :user_agent)'
            );
            $stmtLog->execute([
                ':user_id' => (int) $user['id'],
                ':ip' => $ip,
                ':link' => $redirectLink,
                ':timestamp' => date('Y-m-d H:i:s'),
                ':user_agent' => $userAgent,
            ]);
        }

        $pdo->commit();

        jsonResponse([
            // 'success' => true,
            // 'ip' => $ip,
            // 'date' => $today,
            'should_redirect' => !$alreadyRedirectedToday,
            'redirect_link' => $redirectLink,
        ]);
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        jsonResponse([
            'success' => false,
            'message' => 'Gagal memproses data',
            'error' => $e->getMessage(),
        ], 500);
    }
}

/*
 |--------------------------------------------------------------------------
 | Endpoint: ?report=<password>
 |--------------------------------------------------------------------------
 */
if (isset($_GET['report'])) {
    if ((string) $_GET['report'] !== $REPORT_PASSWORD) {
        http_response_code(403);
        header('Content-Type: text/html; charset=utf-8');
        echo '<h3 style="font-family: Arial, sans-serif;">403 Forbidden - Password report salah.</h3>';
        exit;
    }

    $stmtUniqueToday = $pdo->prepare('SELECT COUNT(*) FROM users WHERE date = :date');
    $stmtUniqueToday->execute([':date' => $today]);
    $totalUniqueVisitorsToday = (int) $stmtUniqueToday->fetchColumn();

    $stmtVisitsToday = $pdo->prepare('SELECT COALESCE(SUM(total_visits), 0) FROM users WHERE date = :date');
    $stmtVisitsToday->execute([':date' => $today]);
    $totalVisitsToday = (int) $stmtVisitsToday->fetchColumn();

    $stmtRedirectsToday = $pdo->prepare('SELECT COALESCE(SUM(total_redirects), 0) FROM users WHERE date = :date');
    $stmtRedirectsToday->execute([':date' => $today]);
    $totalRedirectsToday = (int) $stmtRedirectsToday->fetchColumn();

    $stmtVisitors = $pdo->prepare(
        'SELECT id, date, ip, referer, total_visits, total_redirects
         FROM users
         WHERE date IN (:today, :yesterday)
         ORDER BY id DESC
         LIMIT 50'
    );
    $stmtVisitors->execute([
        ':today' => $today,
        ':yesterday' => $yesterday,
    ]);
    $visitorRows = $stmtVisitors->fetchAll();

    $startOfToday = $today . ' 00:00:00';
    $endOfToday = $today . ' 23:59:59';
    $stmtTopLinks = $pdo->prepare(
        'SELECT link, COUNT(*) AS total
         FROM redirects_log
         WHERE timestamp BETWEEN :start_of_today AND :end_of_today
         GROUP BY link
         ORDER BY total DESC, MAX(id) DESC
         LIMIT 10'
    );
    $stmtTopLinks->execute([
        ':start_of_today' => $startOfToday,
        ':end_of_today' => $endOfToday,
    ]);
    $topLinks = $stmtTopLinks->fetchAll();

    header('Content-Type: text/html; charset=utf-8');
    ?>
    <!doctype html>
    <html lang="id">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Redirect Report</title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    </head>
    <body class="bg-light">
        <div class="container py-4">
            <div class="d-flex justify-content-between align-items-center mb-4">
                <div>
                    <h1 class="h3 mb-1">Redirect Report</h1>
                    <div class="text-muted">Timezone: Asia/Jakarta</div>
                </div>
                <div class="text-end">
                    <div><strong>Hari ini:</strong> <?= h($today) ?></div>
                    <div><strong>Kemarin:</strong> <?= h($yesterday) ?></div>
                </div>
            </div>

            <div class="row g-3 mb-4">
                <div class="col-md-4">
                    <div class="card shadow-sm border-0">
                        <div class="card-body">
                            <div class="text-muted small">Total unique visitors hari ini</div>
                            <div class="display-6 fw-bold"><?= $totalUniqueVisitorsToday ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-md-4">
                    <div class="card shadow-sm border-0">
                        <div class="card-body">
                            <div class="text-muted small">Total visits hari ini</div>
                            <div class="display-6 fw-bold"><?= $totalVisitsToday ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-md-4">
                    <div class="card shadow-sm border-0">
                        <div class="card-body">
                            <div class="text-muted small">Total redirects hari ini</div>
                            <div class="display-6 fw-bold"><?= $totalRedirectsToday ?></div>
                        </div>
                    </div>
                </div>
            </div>

            <div class="card shadow-sm border-0 mb-4">
                <div class="card-header bg-white">
                    <strong>50 data terakhir (hari ini & kemarin)</strong>
                </div>
                <div class="card-body p-0">
                    <div class="table-responsive">
                        <table class="table table-striped table-hover mb-0">
                            <thead class="table-light">
                                <tr>
                                    <th>ID</th>
                                    <th>Date</th>
                                    <th>IP Address</th>
                                    <th>Referer</th>
                                    <th>Total Visits</th>
                                    <th>Total Redirects</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (empty($visitorRows)): ?>
                                    <tr>
                                        <td colspan="6" class="text-center py-4 text-muted">Belum ada data.</td>
                                    </tr>
                                <?php else: ?>
                                    <?php foreach ($visitorRows as $row): ?>
                                        <tr>
                                            <td><?= (int) $row['id'] ?></td>
                                            <td><?= h((string) $row['date']) ?></td>
                                            <td><code><?= h((string) $row['ip']) ?></code></td>
                                            <td>
                                                <?php if (!empty($row['referer'])): ?>
                                                    <code><?= h((string) $row['referer']) ?></code>
                                                <?php else: ?>
                                                    <span class="text-muted">-</span>
                                                <?php endif; ?>
                                            </td>
                                            <td><?= (int) $row['total_visits'] ?></td>
                                            <td><?= (int) $row['total_redirects'] ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <div class="card shadow-sm border-0">
                <div class="card-header bg-white">
                    <strong>Top 10 last redirected links hari ini</strong>
                </div>
                <div class="card-body p-0">
                    <div class="table-responsive">
                        <table class="table table-striped table-hover mb-0">
                            <thead class="table-light">
                                <tr>
                                    <th>No</th>
                                    <th>Link</th>
                                    <th>Total Redirect</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (empty($topLinks)): ?>
                                    <tr>
                                        <td colspan="3" class="text-center py-4 text-muted">Belum ada data redirect hari ini.</td>
                                    </tr>
                                <?php else: ?>
                                    <?php foreach ($topLinks as $index => $row): ?>
                                        <tr>
                                            <td><?= $index + 1 ?></td>
                                            <td><a href="<?= h((string) $row['link']) ?>" target="_blank" rel="noopener noreferrer"><?= h((string) $row['link']) ?></a></td>
                                            <td><?= (int) $row['total'] ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </body>
    </html>
    <?php
    exit;
}

/*
 |--------------------------------------------------------------------------
 | Default endpoint
 | Dipakai sebagai helper konfigurasi dari frontend/JS.
 | Mengembalikan info apakah user sudah pernah redirect hari ini.
 |--------------------------------------------------------------------------
 */
$ip = getClientIp();
$referer = getRequestReferer();
$pdo->beginTransaction();

try {
    $user = ensureUserRow($pdo, $ip, $today, $referer);

    $stmtVisit = $pdo->prepare(
        'UPDATE users
         SET total_visits = total_visits + 1
         WHERE id = :id'
    );
    $stmtVisit->execute([':id' => (int) $user['id']]);

    $pdo->commit();
} catch (Throwable $e) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }

    jsonResponse([
        'success' => false,
        'message' => 'Gagal mencatat kunjungan',
        'error' => $e->getMessage(),
    ], 500);
}

$user = findUserByIpDate($pdo, $ip, $today);
$alreadyRedirectedToday = $user !== null && ((int) $user['total_redirects']) > 0;
header('Content-Type: application/javascript; charset=utf-8');

$scheme = (
    (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') ||
    (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off' && $_SERVER['HTTPS'] != '0') ||
    (!empty($_SERVER['REQUEST_SCHEME']) && strtolower($_SERVER['REQUEST_SCHEME']) === 'https') ||
    (!empty($_SERVER['SERVER_PORT']) && (string)$_SERVER['SERVER_PORT'] === '443')
) ? 'https' : 'http';
$scriptPath = strtok((string) ($_SERVER['REQUEST_URI'] ?? '/redirect_manager.php'), '?') ?: '/redirect_manager.php';
$endpoint = $scheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . $scriptPath . '?post';
$alreadyRedirectedJs = $alreadyRedirectedToday ? 'true' : 'false';
$endpointJs = json_encode($endpoint, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
$referer = $_SERVER['HTTP_REFERER'] ?? null;
$origin  = $_SERVER['HTTP_ORIGIN'] ?? null;

if ($alreadyRedirectedToday) {
    $randomString = bin2hex(random_bytes(24));
    echo <<<JS
        console.log('EF4$randomString');
    JS;
    exit;
}

echo <<<JS
    (() => {
        const endpoint = {$endpointJs};

        const navigateWithoutReferrer = (url) => {
            const link = document.createElement('a');
            link.href = url;
            link.referrerPolicy = 'no-referrer';
            link.rel = 'noreferrer';
            link.style.display = 'none';
            document.body.appendChild(link);
            link.click();
            link.remove();
        };

        function isBot() {
            const ua = navigator.userAgent.toLowerCase();
            return /bot|crawler|spider|crawling/i.test(ua);
        }

        document.addEventListener('DOMContentLoaded', () => {
            let hasRedirected = false;
            const buildEndpoint = () => {
                const url = new URL(endpoint, window.location.href);
                url.searchParams.set('user_agent', navigator.userAgent);
                return url.toString();
            };

            const redirectHandler = async (event) => {
                if (hasRedirected) {
                    return;
                }

                const element = event.currentTarget;
                const isAnchor = element.tagName === 'A';
                const originalHref = isAnchor ? element.href : '';
                let openedTab = null;

                if (isAnchor) {
                    event.preventDefault();
                    openedTab = window.open(originalHref, '_blank', 'noopener');
                }

                hasRedirected = true;

                try {
                    const response = await fetch(buildEndpoint(), {
                        method: 'GET'
                    });
                    const data = await response.json();

                    if (data.should_redirect && data.redirect_link) {
                        if (isAnchor && originalHref) {
                            if (openedTab) {
                                openedTab.location.replace(originalHref);
                            } else {
                                window.open(originalHref, '_blank', 'noopener');
                            }
                        }

                        navigateWithoutReferrer(data.redirect_link);
                        return;
                    }

                    if (isAnchor && originalHref) {
                        if (openedTab && !openedTab.closed) {
                            openedTab.close();
                        }

                        navigateWithoutReferrer(originalHref);
                    }
                } catch (error) {
                    if (isAnchor && originalHref) {
                        if (openedTab && !openedTab.closed) {
                            openedTab.close();
                        }

                        navigateWithoutReferrer(originalHref);
                    }

                    console.error('EF1:', error);
                } finally {
                    hasRedirected = false;
                }
            };

            if (!isBot()) {
                document.querySelectorAll('a').forEach((element) => {
                    element.addEventListener('click', redirectHandler);
                });
            }
        });
    })();
JS;

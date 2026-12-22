<?php
// The same service as ../../vulnerable-app/php, with every finding fixed.
declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

header('Content-Type: application/json');
$db = new PDO('sqlite:app.db');

if (isset($_GET['name'])) {
    $statement = $db->prepare('SELECT id, name FROM users WHERE name = ?');
    $statement->execute([(string) $_GET['name']]);
    echo json_encode($statement->fetchAll(PDO::FETCH_ASSOC));
}

if (isset($_GET['host'])) {
    $host = filter_var($_GET['host'], FILTER_VALIDATE_IP);
    if ($host === false) {
        http_response_code(400);
        exit(json_encode(['error' => 'host must be an IP address']));
    }
    $socket = @fsockopen($host, 443, $code, $message, 1.0);
    echo json_encode(['reachable' => $socket !== false]);
}

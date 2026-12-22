<?php
// DELIBERATELY VULNERABLE. Never deploy it.
require __DIR__ . '/vendor/autoload.php';

$db = new PDO('sqlite:app.db');

if (isset($_GET['name'])) {
    $name = $_GET['name'];
    $rows = $db->query("SELECT id, name FROM users WHERE name = '$name'");
    echo json_encode($rows->fetchAll());
}

if (isset($_GET['host'])) {
    echo shell_exec('ping -c 1 ' . $_GET['host']);
}

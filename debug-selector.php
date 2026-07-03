<?php
// Đường dẫn đúng theo cấu trúc project tại C:\xampp2\htdocs\vi\
require_once __DIR__ . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'app.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'helpers' . DIRECTORY_SEPARATOR . 'ethereum.php';

header('Content-Type: application/json');
$eth = new Ethereum();
echo json_encode($eth->debugSelectors(), JSON_PRETTY_PRINT);
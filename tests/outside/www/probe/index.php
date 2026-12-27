<?php
// The answers Http11Probe asks of a server (its own PhpServer): /echo the request's fields, /cookie its
// cookies, any other path the body of a POST or "OK".
header('Content-Type: text/plain');
$path = strtok($_SERVER['REQUEST_URI'], '?');
if ($path === '/echo') {
    foreach (getallheaders() as $name => $value) echo "$name: $value\n";
} elseif ($path === '/cookie') {
    foreach ($_COOKIE as $name => $value) echo "$name=$value\n";
} else {
    echo $_SERVER['REQUEST_METHOD'] === 'POST' ? file_get_contents('php://input') : 'OK';
}

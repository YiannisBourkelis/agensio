<?php
// The answer HTTP Garden compares: the request as the application was given it, each part in base64.
$fields = [];
foreach (getallheaders() as $name => $value) $fields[] = [base64_encode($name), base64_encode($value)];
echo json_encode(['headers' => $fields, 'body' => base64_encode(file_get_contents('php://input')),
                  'method' => base64_encode($_SERVER['REQUEST_METHOD']), 'uri' => base64_encode($_SERVER['REQUEST_URI']),
                  'version' => base64_encode($_SERVER['SERVER_PROTOCOL'])]);

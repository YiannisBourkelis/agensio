#!/bin/sh
# Answers without reading the request body, which RFC 3875 4.2 allows ("it is not obliged to read
# any of the data"); the sleep lets the body reach the script's socket before it exits.
sleep 0.2
printf 'Content-Type: text/plain\r\n\r\nanswered unread\n'

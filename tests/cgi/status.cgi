#!/bin/sh
# The status asked for (?101), else 404.
printf 'Status: %s\r\nContent-Type: text/plain\r\n\r\nnot here\n' "${QUERY_STRING:-404 Not Found}"

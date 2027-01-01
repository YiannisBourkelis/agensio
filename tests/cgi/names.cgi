#!/bin/sh
# Every variable this script was given more than once, as the kernel holds them: a shell keeps one of each name.
printf 'Content-Type: text/plain\r\n\r\n'
twice=$(tr '\0' '\n' < "/proc/$$/environ" | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | sort | uniq -d | tr '\n' ' ')
printf 'twice=%s path=%s\n' "${twice:-none}" "$PATH"

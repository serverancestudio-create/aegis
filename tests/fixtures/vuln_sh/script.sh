#!/bin/sh
# AEGIS test fixture — intentionally sloppy shell (fake, not for production).
name=$1
echo Hello $name
files=`ls /tmp`
for f in $files; do
  echo $f
done

#!/bin/sh
# provision.sh — dexlib toolchain bootstrap (SKILL §7 runtime prerequisites).
#
# Downloads the five runtime jars (+ the baksmali/smali CLI deps) and compiles
# the three in-repo Java helpers (Restore/StubSafe/DonorMerge — sources ship
# next to this script), then runs DonorMerge --selftest. Idempotent: existing
# jars are kept, classes are recompiled.
#
# Run INSIDE the target directory (the default EXUVIA_DEXLIB is
# /workspace/tools/dexlib; any dir works — point EXUVIA_DEXLIB at it):
#   mkdir -p /workspace/tools/dexlib && cd /workspace/tools/dexlib && \
#   sh /path/to/exuvia/tools/dexlib/provision.sh
#
# Requirements: java (JDK 11+), wget, python3 (only for the selftest step).
# Mirrors: Maven Central first, Aliyun fallback (CN networks).
set -e
cd "$(dirname "$0")"
[ -f Restore.java ] || { echo "provision: run me from a copy inside tools/dexlib (Restore.java missing)"; exit 2; }

M=https://repo1.maven.org/maven2
A=https://maven.aliyun.com/repository/public
for spec in \
  org/smali/dexlib2/2.5.2/dexlib2-2.5.2.jar \
  org/smali/util/2.5.2/util-2.5.2.jar \
  com/google/guava/guava/31.1-jre/guava-31.1-jre.jar \
  org/smali/baksmali/2.5.2/baksmali-2.5.2.jar \
  org/smali/smali/2.5.2/smali-2.5.2.jar \
  com/beust/jcommander/1.82/jcommander-1.82.jar \
  org/antlr/antlr4-runtime/4.5/antlr4-runtime-4.5.jar
do
  f=$(basename "$spec")
  if [ ! -s "$f" ]; then
    wget -q --timeout=90 "$M/$spec" || wget -q --timeout=90 "$A/$spec" || { echo "FAIL downloading $spec"; exit 1; }
    echo "fetched $f"
  fi
done

CP="dexlib2-2.5.2.jar:util-2.5.2.jar:guava-31.1-jre.jar"
javac -cp "$CP" Restore.java StubSafe.java DonorMerge.java DexSplit.java
echo "compiled Restore/StubSafe/DonorMerge/DexSplit"

java -cp "$CP:." DonorMerge --selftest
echo "provision: ALL GREEN — point EXUVIA_DEXLIB at $(pwd)"

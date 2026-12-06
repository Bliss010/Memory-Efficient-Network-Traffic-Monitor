#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
mkdir -p results
# Default is the archived implementation; optional argument points to a compatible src folder.
src=${1:-source_snapshot}
${CXX:-g++} -std=c++17 -O2 -Wall -Wextra -pedantic -I"$src" test_synthetic_exact.cpp "$src/exact.cpp" -o "$build/test_exact"
"$build/test_exact" data/synthetic_large.csv results | tee results/synthetic_test_results.txt
python3 verify_reference.py data/synthetic_large.csv results | tee results/synthetic_reference_verification.txt

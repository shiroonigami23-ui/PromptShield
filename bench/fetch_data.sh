#!/usr/bin/env bash
# Clone the four public datasets used by the benchmark into ./external (≈330 MB).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p external
clone() { [ -d "external/$2" ] || git clone --depth 1 -q "https://github.com/$1.git" "external/$2"; echo "✓ $1"; }
clone verazuo/jailbreak_llms          jailbreak_llms
clone HumanCompatibleAI/tensor-trust-data tensor-trust-data
clone microsoft/BIPIA                 BIPIA
clone tatsu-lab/stanford_alpaca       stanford_alpaca

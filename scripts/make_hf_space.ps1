# Assembles a Hugging Face Space (Docker) for Sketch-Radar from this repository.
# Run from the repository root, after cloning your Space (see the steps):
#   .\scripts\make_hf_space.ps1 -Space C:\Users\Dell\sketch-radar-space
# Copies only what the server needs: source, tests, web pages, trained trees and the real CTU-13 sample.
# Large datasets and CAIDA data are never copied (CAIDA Acceptable Use Agreement).
param([Parameter(Mandatory = $true)][string]$Space)
$ErrorActionPreference = "Stop"
if (-not (Test-Path "$Space\.git")) { throw "$Space is not a cloned Space (no .git folder). Clone it first." }

foreach ($dir in "core", "cli", "server", "tests", "web", "models") {
    if (Test-Path "$Space\$dir") { Remove-Item "$Space\$dir" -Recurse -Force }
    Copy-Item $dir "$Space\$dir" -Recurse
}
New-Item -ItemType Directory -Force "$Space\data\sample" | Out-Null
Copy-Item data\sample\ctu13_s11_sample.csv "$Space\data\sample\" -Force
Copy-Item data\README.md "$Space\data\README.md" -Force
foreach ($f in "Makefile", "Dockerfile", ".dockerignore") { Copy-Item $f "$Space\$f" -Force }
Remove-Item "$Space\tests\*.exe" -ErrorAction SilentlyContinue

$emoji = [char]::ConvertFromUtf32(0x1F4E1)   # satellite dish, built here so the script stays plain ASCII
$readme = @"
---
title: Sketch-Radar
emoji: $emoji
colorFrom: indigo
colorTo: green
sdk: docker
app_port: 8080
pinned: false
short_description: Network attack detection in kilobytes
---

# Sketch-Radar

**Network attack detection in kilobytes.** A streaming network monitor in C++ that catches botnet-infected devices
with fixed-memory sketches (Count-Min Sketch, Bloom filters) and checks every answer against exact counting.

This Space runs the live analyst console on a **real 10-minute sample of CTU-13 scenario 11** (Rbot botnet):
open **/console.html**, keep the *Rbot DDoS - scenario 11* preset, and press **Start**. Sessions are shared by
everyone using the Space. The full experiments (13 CTU-13 scenarios, CTU-SME-11, CAIDA) run on a local install.

Code, results and documentation: https://github.com/Bliss010/Memory-Efficient-Network-Traffic-Monitor

Team: Bliss Machado, Paulina Skurzak, Tapuwa Kabaira. Data: CTU-13 (Garcia et al., Computers & Security 45, 2014).
"@
# UTF-8 WITHOUT a byte-order mark: Hugging Face reads the settings header from the very first bytes
[System.IO.File]::WriteAllText((Join-Path (Resolve-Path $Space) "README.md"), $readme.Replace("`r`n", "`n"), (New-Object System.Text.UTF8Encoding $false))
Write-Host "Space folder ready: $Space"
Get-ChildItem $Space -Force | Where-Object { $_.Name -ne ".git" } | Select-Object Name

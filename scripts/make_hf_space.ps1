# Assembles a Hugging Face Space (Gradio SDK; app.py compiles and runs the C++ server) for Sketch-Radar from this repository.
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
foreach ($f in "Makefile", "app.py", "packages.txt") { Copy-Item $f "$Space\$f" -Force }
Remove-Item "$Space\tests\*.exe" -ErrorAction SilentlyContinue

# Keep the settings header that Hugging Face created (it holds the right sdk and sdk_version);
# make sure it starts app.py, then replace the description below it.
$old = Get-Content -Raw -Encoding UTF8 "$Space\README.md"
$parts = $old -split "(?m)^---\s*$", 3
if ($parts.Count -lt 3) { throw "The Space README has no settings header. Create the Space on huggingface.co first, then clone it." }
$header = ($parts[1].Trim() -split "`r?`n" | Where-Object { $_ -notmatch "^\s*app_file\s*:" -and $_ -notmatch "^\s*short_description\s*:" }) -join "`n"
$header += "`napp_file: app.py`nshort_description: Network attack detection in kilobytes"
$readme = @"
---
$header
---

# Sketch-Radar

**Network attack detection in kilobytes.** A streaming network monitor in C++ that catches botnet-infected devices
with fixed-memory sketches (Count-Min Sketch, Bloom filters) and checks every answer against exact counting.

This Space compiles and runs the real C++ server and its live analyst console on a **real 10-minute sample of
CTU-13 scenario 11** (Rbot botnet): open **/console.html**, keep the *Rbot DDoS - scenario 11* preset, and press
**Start**. Sessions are shared by everyone using the Space. The full experiments (13 CTU-13 scenarios, CTU-SME-11,
CAIDA) run on a local install.

Code, results and documentation: https://github.com/Bliss010/Memory-Efficient-Network-Traffic-Monitor

Team: Bliss Machado, Paulina Skurzak, Tapuwa Kabaira. Data: CTU-13 (Garcia et al., Computers & Security 45, 2014).
"@
[System.IO.File]::WriteAllText((Join-Path (Resolve-Path $Space) "README.md"), $readme.Replace("`r`n", "`n"), (New-Object System.Text.UTF8Encoding $false))
Write-Host "Space folder ready: $Space"
Get-ChildItem $Space -Force | Where-Object { $_.Name -ne ".git" } | Select-Object Name

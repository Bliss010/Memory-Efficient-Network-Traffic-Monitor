# Downloads and converts CTU-13 scenarios (real botnet captures, labeled bidirectional NetFlows).
# Run from the repository root:
#   .\scripts\download_ctu13.ps1                    # every scenario that is not converted yet
#   .\scripts\download_ctu13.ps1 -Scenarios 1,2,12  # only these
#   .\scripts\download_ctu13.ps1 -KeepRaw           # keep the .binetflow files after converting
# Scenario n is CTU-Malware-Capture-Botnet-(41+n) on the Stratosphere Lab server.
param(
    [int[]]$Scenarios = (1..13),
    [switch]$KeepRaw,
    [double]$MinFreeGB = 3
)
$ErrorActionPreference = "Stop"
$base = "https://mcfp.felk.cvut.cz/publicDatasets"
$outDir = "data\ctu13"
New-Item -ItemType Directory -Force $outDir | Out-Null

foreach ($n in $Scenarios) {
    if ($n -lt 1 -or $n -gt 13) { Write-Host "Skipping $n (scenarios are 1 to 13)"; continue }
    $csv = Join-Path $outDir "scenario$n.csv"
    if (Test-Path $csv) { Write-Host "Scenario ${n}: already converted ($csv)"; continue }

    $freeGB = (Get-PSDrive ($PWD.Drive.Name)).Free / 1GB
    if ($freeGB -lt $MinFreeGB) {
        Write-Host ("Stopping: only {0:N1} GB free (need {1} GB). Free some space and run again." -f $freeGB, $MinFreeGB)
        break
    }

    $botnet = 41 + $n
    $folder = "$base/CTU-Malware-Capture-Botnet-$botnet/detailed-bidirectional-flow-labels/"
    Write-Host "Scenario ${n}: looking in $folder"
    $page = $null
    for ($try = 1; $try -le 4 -and -not $page; $try++) {
        try {
            $page = Invoke-WebRequest -Uri $folder -UseBasicParsing
        } catch {
            Write-Host "  Could not open the folder (try $try of 4): $($_.Exception.Message)"
            if ($try -lt 4) { Write-Host "  Waiting 30 s (is the internet connected?) ..."; Start-Sleep -Seconds 30 }
        }
    }
    if (-not $page) { Write-Host "  Giving up on scenario $n for now; run the script again later."; continue }
    $name = ($page.Links | ForEach-Object { $_.href } | Where-Object { $_ -match '\.binetflow$' } | Select-Object -First 1)
    if (-not $name) { Write-Host "  No .binetflow file found in the folder."; continue }
    $name = [System.Uri]::UnescapeDataString(($name -split '/')[-1])
    $raw = Join-Path $outDir "scenario$n.binetflow"

    if (Test-Path $raw) { Write-Host "  Resuming the earlier, unfinished download of $name ..." }
    else { Write-Host "  Downloading $name ..." }
    # -C - resumes a partial file; retries cover dropped connections
    curl.exe -L --fail --retry 8 --retry-delay 10 --retry-all-errors -C - -o $raw "$folder$name"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $raw)) {
        Write-Host "  Download stopped (curl code $LASTEXITCODE). The partial file is kept; run the script again to resume."
        continue
    }

    Write-Host "  Converting to $csv ..."
    python scripts\ctu13_to_csv.py $raw $csv
    if ($LASTEXITCODE -ne 0) { Write-Host "  Conversion failed; the raw file is kept: $raw"; continue }

    if (-not $KeepRaw) { Remove-Item $raw; Write-Host "  Deleted the raw file to save space." }
}
Write-Host "Done. Summarise everything with:  python scripts\dataset_stats.py data\ctu13\*.csv"

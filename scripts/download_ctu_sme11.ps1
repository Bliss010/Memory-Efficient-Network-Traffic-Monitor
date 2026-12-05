# Downloads CTU-SME-11 (Stratosphere Lab, real network, 20-26 February 2023, CC BY 4.0) and keeps only the
# labeled Zeek flow logs: each device archive is streamed from Zenodo straight into tar, so the large packet
# captures are never written to disk. The logs are then converted to our CSV format.
# Run from the repository root:
#   .\scripts\download_ctu_sme11.ps1                          # the default devices (Windows and Linux VMs)
#   .\scripts\download_ctu_sme11.ps1 -Devices Echo,RaspberryPi
#   .\scripts\download_ctu_sme11.ps1 -Devices All
param(
    [string[]]$Devices = @("Win7AD", "Win7full1", "Win7full2", "Win7full3", "Ubuntu"),
    [double]$MinFreeGB = 2
)
$ErrorActionPreference = "Stop"
$record = "https://zenodo.org/records/7958259/files"
$files = [ordered]@{
    "Win7AD"      = "CTU-SME-11_Experiment-VM-Microsoft-Windows7AD-1_v1.0.0.tar.bz2"
    "Win7full1"   = "CTU-SME-11_Experiment-VM-Microsoft-Windows7full-1_v1.0.0.tar.bz2"
    "Win7full2"   = "CTU-SME-11_Experiment-VM-Microsoft-Windows7full-2_v1.0.0.tar.bz2"
    "Win7full3"   = "CTU-SME-11_Experiment-VM-Microsoft-Windows7full-3_v1.0.0.tar.bz2"
    "Ubuntu"      = "CTU-SME-11_Experiment-VM-Linux-Ubuntu2204-1_v1.0.0.tar.bz2"
    "Echo"        = "CTU-SME-11_Honeypot-Assistant-Amazon-Echo1stGen-1_v1.0.0.tar.bz2"
    "RaspberryPi" = "CTU-SME-11_Honeypot-Minicomputer-RaspberryPi-Gen3-20_v1.0.0.tar.bz2"
    "Chromecast"  = "CTU-SME-11_Honeypot-TVAssistant-Google-ChromecastGen2-1_v1.0.0.tar.bz2"
    "MacBook"     = "CTU-SME-11_Hardware-Laptop-MacOS-Macbook-Air13in2015-1_v1.0.0.tar.bz2"
    "Android"     = "CTU-SME-11_Hardware-Smartphone-Android-Nokia-TA1043-1_v1.0.0.tar.bz2"
    "iPhone"      = "CTU-SME-11_Hardware-Smartphone-iOS-iPhone-Xs-1_v1.0.0.tar.bz2"
}
if ($Devices -contains "All") { $Devices = @($files.Keys) }
$root = "data\ctu-sme-11"
New-Item -ItemType Directory -Force "$root\zeek", "$root\csv" | Out-Null

Write-Host "Summary table and README ..."
curl.exe -L --fail -s -o "$root\CTU-SME-11_summary_table.csv" "$record/CTU-SME-11_summary_table.csv?download=1"
curl.exe -L --fail -s -o "$root\README.md" "$record/README.md?download=1"
if (Test-Path "$root\CTU-SME-11_summary_table.csv") { Get-Content "$root\CTU-SME-11_summary_table.csv" | Write-Host }

foreach ($d in $Devices) {
    if (-not $files.Contains($d)) { Write-Host "Unknown device $d (choose from: $($files.Keys -join ', '))"; continue }
    $name = $files[$d]
    $done = "$root\zeek\$d.done"
    if (Test-Path $done) { Write-Host "${d}: already downloaded"; continue }
    $freeGB = (Get-PSDrive ($PWD.Drive.Name)).Free / 1GB
    if ($freeGB -lt $MinFreeGB) { Write-Host ("Stopping: only {0:N1} GB free." -f $freeGB); break }

    $dest = "$root\zeek\$d"
    New-Item -ItemType Directory -Force $dest | Out-Null
    Write-Host "${d}: streaming $name and keeping only the labeled Zeek logs (this reads the whole archive once) ..."
    # cmd.exe pipes raw bytes from curl into tar; only files whose names contain "labeled" are written
    $url = "$record/$name" + "?download=1"
    cmd /c "curl.exe -L --fail --retry 5 --retry-delay 10 -s $url | tar -xjf - -C $dest --include=*labeled*"
    $logs = Get-ChildItem $dest -Recurse -File | Where-Object { $_.Name -like "*labeled*" }
    if (-not $logs) { Write-Host "  No labeled logs extracted (download interrupted?). Run the script again to retry."; continue }
    foreach ($log in $logs) {
        $csv = "$root\csv\$d-$($log.Directory.Name)-$($log.BaseName -replace '[^A-Za-z0-9_-]','_').csv"
        python scripts\zeek_labeled_to_csv.py $log.FullName $csv
    }
    New-Item -ItemType File -Force $done | Out-Null
}
Write-Host "Done. Summarise with:  python scripts\dataset_stats.py data\ctu-sme-11\csv\*.csv"

# Windows build without CMake or make. Run from the repository root:   .\build.ps1
$ErrorActionPreference = "Stop"
$core = Get-ChildItem core\*.cpp | ForEach-Object { $_.FullName }
Write-Host "Building monitor.exe ..."
g++ -std=c++17 -O2 -Wall -Wextra -Icore -static -o monitor.exe cli\main.cpp $core -pthread
Write-Host "Building run_tests.exe ..."
g++ -std=c++17 -O2 -Wall -Wextra -Icore -static -o run_tests.exe tests\test_engine.cpp $core -pthread
Write-Host "Done. Run .\run_tests.exe and python tests\run_tests.py to test."

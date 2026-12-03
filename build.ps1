# Windows build without CMake or make. Run from the repository root:   .\build.ps1
$ErrorActionPreference = "Stop"
$core = Get-ChildItem core\*.cpp | ForEach-Object { $_.FullName }
$server = @("server\api.cpp", "server\http_server.cpp", "server\json.cpp", "server\monitor_service.cpp")
$flags = @("-std=c++17", "-O2", "-Wall", "-Wextra", "-Icore", "-Iserver", "-static")
Write-Host "Building monitor.exe ..."
g++ @flags -o monitor.exe cli\main.cpp $core -pthread
Write-Host "Building monitor-server.exe ..."
g++ @flags -o monitor-server.exe server\main.cpp $server $core -pthread -lws2_32
Write-Host "Building run_tests.exe ..."
g++ @flags -o run_tests.exe tests\test_engine.cpp $core -pthread
Write-Host "Building run_server_tests.exe ..."
g++ @flags -o run_server_tests.exe tests\test_server.cpp $server $core -pthread -lws2_32
Write-Host "Done. Tests: .\run_tests.exe ; .\run_server_tests.exe ; python tests\run_tests.py"
Write-Host "Server:  .\monitor-server.exe   then open http://localhost:8080/"

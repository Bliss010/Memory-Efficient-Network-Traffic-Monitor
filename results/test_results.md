# Test results

C++ unit tests (tests/test_engine.cpp): **49 passed, 0 failed**

| Test | Algorithm or feature | Expected result | Actual result | Pass/Fail |
|---|---|---|---|---|
| TC01 | Exact counts and top-3 | 10.0.0.1=8, .2=6, .3=4 | 10.0.0.1=8, 10.0.0.2=6, 10.0.0.3=4 | Pass |
| TC02 | Count-Min never undercounts (64 KB) | 0 undercounts | 0 undercounts | Pass |
| TC03 | Bloom filter 'new' answers are correct | reported, no crash | 4 of 7645 new connections called seen | Pass |
| TC04/TC05 | Spike detection matches labels | 1 alert (10.0.0.99), precision 1, recall 1 | precision 1.000, recall 1.000, caught 1/1 | Pass |
| TC06 | Results file is written | JSON results file saved | saved | Pass |
| TC07 | Empty file | 'No records', no crash | No records | Pass |
| TC08 | Header only | 'No records', no crash | No records | Pass |
| TC09 | One record | 1 device with count 1 | 1 device(s): [('10.0.0.7', 1)] | Pass |
| TC10 | k larger than devices | all 5 devices, 5..1 | 5, 4, 3, 2, 1 | Pass |
| TC11 | k = 1 | 10.0.0.25 = 5 | [('10.0.0.25', 5)] | Pass |
| TC12 | Tiny memory (8 KB) | runs, error higher, 0 undercounts | runs, 0 undercounts | Pass |
| TC13 | Threshold 0 | runs; every device with a new connection alerts (checked in unit tests) | runs | Pass |
| TC14 | Missing file (menu) | 'File not found', back to menu | File not found | Pass |
| TC15 | Broken lines | 5 valid, 7 skipped | 7 skipped | Pass |
| TC16 | Letters at the menu | 'Invalid choice', menu again | Invalid choice | Pass |
| TC17 | Out-of-range menu number | 'Invalid choice' twice | 2 x Invalid choice | Pass |
| TC18 | Negative k | rejected, k kept at 10 | Keeping 10 | Pass |
| TC19 | Zero memory | rejected, memory kept at 256 | Keeping 256 | Pass |
| TC20 | Run before opening a file | 'Open a file first' | Open a file first | Pass |
| TC21 | Invalid Bloom reset choice | rejected, keeps rotate | Keeping rotate | Pass |
| TC22 | Features, train, test pipeline | tree trained and scored | ok | Pass |
| TC23 | Train on a missing file | 'File not found', no crash | File not found | Pass |

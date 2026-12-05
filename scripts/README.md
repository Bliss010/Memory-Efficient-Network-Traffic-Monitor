# scripts/

Python, used only before and after the C++ program (data preparation and figures), standard library except figures.

| Script | What |
|---|---|
| ctu13_to_csv.py | CTU-13 `.binetflow` to our CSV, with botnet / normal / background labels |
| caida_to_csv.py | pcap or pcap.gz (CAIDA, MAWI, DDoS 2007) to our CSV; decodes VLAN, MPLS, PPPoE |
| tii_to_csv.py | TII-SSRC-23 CSV to our CSV, sorted by time |
| make_samples.py | Cut a small real CTU-13 sample around its first botnet activity |
| download_ctu13.ps1 | Download and convert any of the 13 CTU-13 scenarios (Windows PowerShell) |
| download_ctu_sme11.ps1 | CTU-SME-11 (real network, February 2023): streams each device archive and keeps only the labeled Zeek logs, then converts them |
| build_sme11_devices.py | Builds one CSV per CTU-SME-11 device from all of its daily connection logs (already extracted) |
| merge_device_csvs.py | Joins each CTU-SME-11 device's CSV pieces into one time-ordered CSV per device |
| analyze_loso.py | Statistics and figures for `monitor loso` and `monitor crosstest` results |
| zeek_labeled_to_csv.py | Labeled Zeek conn logs (CTU-IDSEVAL-6, CTU-SME-11, IoT-23) to our CSV, sorted by time |
| dataset_stats.py | Summary table of converted datasets: records, duration, labels, infected hosts, networks |
| make_figures.py | Result figures (needs matplotlib) |

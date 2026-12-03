# scripts/

Python, used only before and after the C++ program (data preparation and figures), standard library except figures.

| Script | What |
|---|---|
| ctu13_to_csv.py | CTU-13 `.binetflow` to our CSV, with botnet / normal / background labels |
| caida_to_csv.py | pcap or pcap.gz (CAIDA, MAWI, DDoS 2007) to our CSV; decodes VLAN, MPLS, PPPoE |
| tii_to_csv.py | TII-SSRC-23 CSV to our CSV, sorted by time |
| make_samples.py | Cut a small real CTU-13 sample around its first botnet activity |
| make_figures.py | Result figures (needs matplotlib) |

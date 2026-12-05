# Data

All results and demos use real traffic: CTU-13 and CAIDA 2026. Large datasets are not committed
(`data/` is in `.gitignore` except this file and `sample/`).

## CTU-13 (labeled botnet traffic)
Download the `.binetflow` file from `detailed-bidirectional-flow-labels/` of each scenario page at
https://www.stratosphereips.org/datasets-ctu13 (scenario 9 = CTU-Malware-Capture-Botnet-50, 10 = -51, 11 = -52), then:
```bash
python scripts/ctu13_to_csv.py scenario11.binetflow data/ctu13/scenario11.csv
```
Labels: 1 = from a botnet host, 0 = verified normal, 2 = background (processed, not scored).

## CTU-SME-11 (real network, February 2023)
11 real devices (Windows and Linux VMs, macOS, Android, iPhone, IoT) on a network in Prague for 7 days,
infected with malware or exposed to attacks and then factory reset; 99 million expert-labeled flows
(Benign, Malicious, Background). Stratosphere Lab, CC BY 4.0, doi:10.5281/zenodo.7958259.
```powershell
.\scripts\download_ctu_sme11.ps1            # default devices; -Devices All for every device
```
Only the labeled Zeek logs are kept; the packet captures are streamed past and never saved.

## CAIDA 100G 2026 (backbone traffic)
Request access at caida.org. With rclone (Swift) configured as `limbo`:
```bash
rclone cat --head 2000000000 "limbo:100g-anon-pcap-2026/<path>.dira.anon.pcap.gz" > data/caida/partial_dira.pcap.gz
python scripts/caida_to_csv.py data/caida/partial_dira.pcap.gz data/caida/caida_1m.csv --max 1000000
```
The converter decodes Ethernet, VLAN, MPLS and PPPoE headers. CAIDA has no labels.

## Samples (real traffic only)
`data/sample/ctu13_s11_sample.csv` is a real slice of CTU-13 scenario 11 around its first botnet activity, made with
```bash
python scripts/make_samples.py data/ctu13/scenario11.csv data/sample/ctu13_s11_sample.csv --minutes 10
```
It is the only dataset file committed to the repository. **CAIDA data is never committed or shared**
(CAIDA Acceptable Use Agreement); it stays on the machine it was downloaded to.

The files in `tests/test_data/` are not datasets: they are small hand-written test cases with known answers
(for example, a device that appears exactly 8 times), used only to check correctness.

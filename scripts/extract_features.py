import os
import subprocess

pcap_file = 'data/traffic.pcap'
csv_file = 'data/traffic.csv'

if not os.path.exists(pcap_file):
    print(f"ERROR: PCAP file '{pcap_file}' not found. Please run tshark capture first.")
    exit(1)

print(f"Extracting from {pcap_file} to {csv_file} using tshark CLI...")

fields = [
    'frame.number',
    'frame.time',
    'ip.src',
    'ip.dst',
    'frame.protocols',
    'frame.len'
]

fields_args = ' -e ' + ' -e '.join(fields)
cmd = f'tshark -r {pcap_file} -T fields -E header=y -E separator=, {fields_args} > {csv_file}'

try:
    subprocess.run(cmd, shell=True, check=True)
    print(f"Extraction completed. Output saved to {csv_file}")
except subprocess.CalledProcessError as e:
    print(f"Error during extraction: {e}")
    exit(1)

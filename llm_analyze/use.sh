# Analyze anomalies only
python3 main.py --analyze

# Run eBPF probe suggestion
python3 main.py --probe

# Do all in sequence
python3 main.py --chain all

# Run only analysis and remediation
python3 main.py --chain analyze,remediate

# Specify a different config file
python3 main.py --config myconfig.json --chain all

import os
import json
import subprocess
import requests
import argparse
import sys

CONFIG = {}

def load_config(path="config.json"):
    global CONFIG
    try:
        with open(path, "r") as f:
            CONFIG = json.load(f)
    except Exception as e:
        print(f"Failed to load config: {e}")
        sys.exit(1)

def fetch_metrics():
    try:
        resp = requests.get(CONFIG["metrics_url"])
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        print(f"Error fetching metrics: {e}")
        return {}

def fetch_logs():
    try:
        with open(CONFIG["log_file"], "r") as f:
            return f.readlines()[-50:]
    except Exception as e:
        print(f"Error reading logs: {e}")
        return []

def run_strace(pid):
    try:
        cmd = f"strace -p {pid} -c -T -o /tmp/strace_output"
        subprocess.run(cmd, shell=True, timeout=10)
        with open("/tmp/strace_output", "r") as f:
            return f.read()
    except Exception as e:
        return f"Failed to run strace: {e}"

def call_llm(prompt: str):
    provider = CONFIG["llm"]["provider"]
    if provider == "grok":
        headers = {"Authorization": f"Bearer {os.getenv(CONFIG['llm']['api_key_env'])}"}
        payload = {"query": prompt}
        resp = requests.post(CONFIG["llm"]["endpoint"], json=payload, headers=headers)
        resp.raise_for_status()
        return resp.json()["response"]
    elif provider == "ollama":
        payload = {
            "model": CONFIG["llm"]["model"],
            "prompt": prompt,
            "stream": False
        }
        resp = requests.post(CONFIG["llm"]["endpoint"], json=payload)
        resp.raise_for_status()
        return resp.json()["response"]
    else:
        raise ValueError(f"Unsupported LLM provider: {provider}")

def analyze_anomaly(metrics, logs):
    print("\n🔍 Analyzing anomalies...")
    prompt = f"Analyze these probex metrics and logs for anomalies:\nMetrics: {json.dumps(metrics, indent=2)}\nLogs: {''.join(logs)}"
    response = call_llm(prompt)
    print("Anomaly Analysis:\n", response)

def suggest_probes():
    print("\n🔧 Generating probe suggestions...")
    output = run_strace(CONFIG["strace_pid"])
    prompt = f"Analyze this strace output and suggest eBPF probes:\n{output}"
    suggestion = call_llm(prompt)
    try:
        probes = json.loads(suggestion)
        with open(CONFIG["probe_output_path"], "w") as f:
            json.dump(probes, f, indent=2)
        subprocess.run("cd /probex && go generate && go build -o probex && systemctl restart probex", shell=True)
        print("✅ Probes written and probex restarted.")
    except json.JSONDecodeError:
        print("❌ Failed to parse probe suggestions:\n", suggestion)

def generate_remediation(metrics, logs):
    if not CONFIG.get("enable_remediation", False):
        print("Remediation disabled in config.")
        return
    print("\n🛠️ Generating remediation script...")
    prompt = f"Generate a bash script to remediate issues based on these metrics and logs:\nMetrics: {json.dumps(metrics, indent=2)}\nLogs: {''.join(logs)}"
    script = call_llm(prompt)
    path = CONFIG["remediation_script_path"]
    with open(path, "w") as f:
        f.write(script)
    print(f"Running script: {path}")
    subprocess.run(f"bash {path}", shell=True)

def chain_tasks(task_list):
    metrics = fetch_metrics()
    logs = fetch_logs()
    for task in task_list:
        if task == "analyze":
            analyze_anomaly(metrics, logs)
        elif task == "probe":
            suggest_probes()
        elif task == "remediate":
            generate_remediation(metrics, logs)
        else:
            print(f"Unknown task: {task}")

def parse_args():
    parser = argparse.ArgumentParser(description="LLM-based observability automation tool")
    parser.add_argument("--analyze", action="store_true", help="Run anomaly analysis")
    parser.add_argument("--probe", action="store_true", help="Suggest eBPF probes")
    parser.add_argument("--remediate", action="store_true", help="Generate and run remediation")
    parser.add_argument("--chain", type=str, help="Chain tasks: analyze,probe,remediate or all")
    parser.add_argument("--config", type=str, default="config.json", help="Path to config file")
    return parser.parse_args()

def main():
    args = parse_args()
    load_config(args.config)

    if args.chain:
        if args.chain.lower() == "all":
            chain_tasks(["analyze", "probe", "remediate"])
        else:
            chain_tasks(args.chain.split(","))
    else:
        metrics, logs = fetch_metrics(), fetch_logs()
        if args.analyze:
            analyze_anomaly(metrics, logs)
        if args.probe:
            suggest_probes()
        if args.remediate:
            generate_remediation(metrics, logs)

if __name__ == "__main__":
    main()

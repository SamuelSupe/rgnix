from pathlib import Path
import json, os, subprocess

repo = Path('/Users/livesite/Documents/ChatGPT/rgnix')
raw = repo / '.local/hyper-opt-20261026'
python = '/home/livesite/rgnix-cache-protocol-venv/bin/python'
base = '/home/livesite/rgnix-hyper-opt-20261026/bin/baseline'
candidate = '/home/livesite/rgnix-hyper-opt-20261026/bin/candidate'
assert (raw/'binary-final-sha256.txt').exists()
plan = json.loads((raw/'benchmark-plan.json').read_text())
records = []
for round in range(plan['rounds']):
    order = plan['odd_round_order'] if round % 2 == 0 else plan['even_round_order']
    for label in order:
        stem = f'tls-cpu-{round+1}-{label}'
        output = raw/(stem+'.json')
        environment = os.environ | {'PYTHONPATH': str(repo/'scripts'), 'RGNIX_TLS_PERF_CERTS': '/home/livesite/rgnix-hyper-opt-20261026/certificates', 'RGNIX_TLS_PERF_REQUESTS': str(plan['requests_per_window']), 'RGNIX_TLS_PERF_OUTPUT': str(output)}
        with (raw/(stem+'.log')).open('w') as log:
            subprocess.run([python, str(raw/'admission-benchmark.py'), candidate if label == 'candidate' else base], cwd=repo, env=environment, stdout=log, stderr=log, check=True)
        record = json.loads(output.read_text()) | {'round': round+1, 'label': label}
        records.append(record)
        (raw/'benchmark.json').write_text(json.dumps({'plan': plan, 'records': records}, indent=2)+'\n')
        print(round+1, label, f"{record['server_cpu_us_per_request']:.1f} us CPU/request", flush=True)

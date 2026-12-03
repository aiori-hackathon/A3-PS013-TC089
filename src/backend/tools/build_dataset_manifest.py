import hashlib, json
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
DATA = BACKEND / 'data' / 'training_logs'
OUT = DATA / 'dataset_manifest.json'

sources = []
for p in sorted(DATA.rglob('*')):
    if not p.is_file() or p.name == 'dataset_manifest.json':
        continue
    h = hashlib.sha256(p.read_bytes()).hexdigest()
    sources.append({
        'path': str(p.relative_to(BACKEND)),
        'bytes': p.stat().st_size,
        'sha256': h,
    })
manifest = {
    'generated_at': __import__('datetime').datetime.utcnow().isoformat() + 'Z',
    'files': sources,
}
OUT.write_text(json.dumps(manifest, indent=2))
print(len(sources), OUT)

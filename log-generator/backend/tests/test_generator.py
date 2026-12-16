from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health():
    r = client.get('/api/health')
    assert r.status_code == 200
    assert r.json()['status'] == 'ok'


def test_generate_and_tamper():
    r = client.post('/api/generate', json={
        'scenario': 'brute_force', 'format': 'syslog', 'volume': 3,
        'rate_per_second': 2, 'source_name': 'test-source'
    })
    assert r.status_code == 200
    data = r.json()
    assert data['count'] == 3
    assert len(data['records']) == 3
    record = data['records'][0]
    t = client.post('/api/tamper', json={'raw': record['raw'], 'tamper_type': 'ip', 'format': 'syslog'})
    assert t.status_code == 200
    body = t.json()
    assert body['changed'] is True
    assert body['original_hash'] == record['sha256']
    assert body['modified_hash'] != record['sha256']

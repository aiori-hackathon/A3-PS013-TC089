"""Build reproducible hybrid training dataset.

- Raw files are never modified.
- Labels: explicit/field-derived where available, else conservative weak rules.
- Anomaly column is a training indicator, not confirmed attack ground truth.
"""
from __future__ import annotations

import csv, hashlib, json, re
from datetime import datetime, timezone
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
DATA = BACKEND / 'data' / 'training_logs'
LOGHUB = DATA / 'loghub2k'
AIT = DATA / 'ait'
SAMPLE = BACKEND.parent / 'sample_data'
OUT_DIR = DATA / 'processed'
OUT_DIR.mkdir(parents=True, exist_ok=True)

CATEGORIES = [
    'AUTHENTICATION_SUCCESS','AUTHENTICATION_FAILURE','ACCESS_DENIED','SUSPICIOUS_REQUEST',
    'WEB_RECONNAISSANCE','APPLICATION_ERROR','CONFIGURATION_ACCESS','PRIVILEGE_RELATED',
    'NETWORK_RELATED','UNKNOWN_NEEDS_INVESTIGATION'
]
SUSPICIOUS_CATS = {'AUTHENTICATION_FAILURE','ACCESS_DENIED','SUSPICIOUS_REQUEST','WEB_RECONNAISSANCE','CONFIGURATION_ACCESS','PRIVILEGE_RELATED','APPLICATION_ERROR'}

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024*1024), b''):
            h.update(chunk)
    return h.hexdigest()

def norm_text(text: str) -> str:
    return ' '.join(str(text).split())[:1000]

def weak_label(text: str, source: str='generic') -> tuple[str,str,int]:
    t = (text or '').lower()
    # explicit suspicious patterns
    if any(x in t for x in ['failed password','authentication failure','invalid user','login failed','invalid password','check pass; user unknown','possible break-in attempt']):
        return 'AUTHENTICATION_FAILURE','weak_rule',1
    if any(x in t for x in ['accepted password','session opened for user','login accepted','authentication success','successful login','user login successful','logged in successfully']):
        return 'AUTHENTICATION_SUCCESS','weak_rule',0
    if any(x in t for x in ['sudo:','su:','privilege escalation','uid=0','euid=0','useradd','usermod','groupadd','chmod 777','chown root']):
        return 'PRIVILEGE_RELATED','weak_rule',1
    if any(x in t for x in ['/etc/passwd','/etc/shadow','.env','.git/config','wp-admin','phpmyadmin','config.php','backup.sql','/manager','id_rsa','/proc/self']):
        return 'CONFIGURATION_ACCESS','weak_rule',1
    if any(x in t for x in ['nmap','masscan','nikto','sqlmap','dirbuster','gobuster','wpscan','union select','<script>','../../..','%2e%2e']):
        return 'SUSPICIOUS_REQUEST','weak_rule',1
    # HTTP-aware
    m = re.search(r'\b([1-5]\d\d)\b', t)
    status = int(m.group(1)) if m else None
    if status in (401,403):
        return 'ACCESS_DENIED','weak_rule',1
    if status == 404 and any(x in t for x in ['/admin','.env','wp','php','backup','config','.git','login','shell','cgi']):
        return 'WEB_RECONNAISSANCE','weak_rule',1
    if status and status >= 500:
        return 'APPLICATION_ERROR','weak_rule',1
    if any(x in t for x in ['access denied','forbidden','permission denied','unauthorized']):
        return 'ACCESS_DENIED','weak_rule',1
    if any(x in t for x in ['exception','traceback','segfault','panic','fatal error','service crashed','internal server error']):
        return 'APPLICATION_ERROR','weak_rule',1
    if status == 200 or ' 200 ' in t:
        return 'NETWORK_RELATED','weak_rule',0
    if any(x in t for x in ['connection refused','timeout','dns','dhcp','tcp','udp','firewall','port ','packet','ssh','http/1','get ','post ','put ','delete ']):
        return 'NETWORK_RELATED','weak_rule',0
    if source in ('OpenSSH','Linux','HPC','Zookeeper','Proxifier','HealthApp'):
        return 'NETWORK_RELATED','source_default',0
    if source == 'Apache':
        return 'NETWORK_RELATED','source_default',0
    return 'UNKNOWN_NEEDS_INVESTIGATION','default',0

def add_row(rows, seen, text, category, anomaly, source, label_method, raw_label=''):
    text = norm_text(text)
    if not text: return
    if category not in CATEGORIES: category = 'UNKNOWN_NEEDS_INVESTIGATION'
    key = (text, category, source)
    if key in seen: return
    seen.add(key)
    rows.append({'text':text,'category':category,'anomaly':int(bool(anomaly)),'source':source,'label_method':label_method,'raw_label':str(raw_label)})

rows=[]; seen=set(); source_meta=[]

# ---- LogHub 2k ----
hdfs_labels={}
hdfs_path = AIT/'hdfs_anomaly_label.csv'
if hdfs_path.exists():
    with hdfs_path.open(encoding='utf-8',errors='replace',newline='') as f:
        for r in csv.DictReader(f):
            hdfs_labels[r.get('BlockId','')] = r.get('Label','Normal')

for p in sorted(LOGHUB.glob('*.csv')):
    source=p.stem
    source_meta.append({'name':f'loghub2k/{p.name}','sha256':sha256(p),'bytes':p.stat().st_size,'kind':'loghub2k'})
    with p.open(encoding='utf-8',errors='replace',newline='') as f:
        for r in csv.DictReader(f):
            text = (r.get('Content') or r.get('EventTemplate') or '').strip()
            if not text:
                text = ' '.join(str(v) for k,v in r.items() if v and k not in ('LineId','EventId','EventTemplate'))
            rl = (r.get('Label') or '').strip()
            cat,how,anom = weak_label(text, source)
            if source in ('BGL','Thunderbird') and rl and rl != '-':
                anom = 1
                how = 'explicit_loghub_label+'+how
                if cat == 'UNKNOWN_NEEDS_INVESTIGATION':
                    cat = 'APPLICATION_ERROR'
            if source == 'HDFS':
                m=re.search(r'(blk_-?\d+)', text)
                if m and m.group(1) in hdfs_labels:
                    hl=hdfs_labels[m.group(1)]
                    rl=hl
                    if hl=='Anomaly':
                        anom=1
                        if cat=='UNKNOWN_NEEDS_INVESTIGATION': cat='APPLICATION_ERROR'
                        how='hdfs_block_label+'+how
            add_row(rows,seen,text,cat,anom,f'loghub:{source}',how,rl)

if hdfs_path.exists():
    source_meta.append({'name':'ait/hdfs_anomaly_label.csv','sha256':sha256(hdfs_path),'bytes':hdfs_path.stat().st_size,'kind':'ait_label'})

# ---- Sample data with field-aware labels ----
def label_sample_record(rec: dict, filename: str) -> tuple[str,str,int,str]:
    raw_label = str(rec.get('event_type') or rec.get('event') or rec.get('action') or rec.get('level') or '')
    status = rec.get('status_code')
    try: status=int(status)
    except Exception: status=None
    text = ' '.join(str(rec.get(k,'')) for k in ['message','description','event','event_type','action','path','user_agent','level','service'])
    t=text.lower(); et=str(rec.get('event_type','')).upper(); action=str(rec.get('action','')).upper()
    # strong field-driven mappings
    if et in ('LOGIN_FAILURE','AUTH_FAILURE') or 'failed password' in t or 'invalid user' in t or 'authentication failure' in t:
        return 'AUTHENTICATION_FAILURE','sample_field',1,text
    if et in ('LOGIN_SUCCESS','AUTH_SUCCESS') or 'accepted password' in t or 'login successful' in t or 'session opened' in t:
        return 'AUTHENTICATION_SUCCESS','sample_field',0,text
    if et in ('PRIVILEGE_CHANGE','PRIV_ESCALATION','SUDO','ACCOUNT_CHANGE') or 'sudo' in t or 'privilege' in t or 'useradd' in t:
        return 'PRIVILEGE_RELATED','sample_field',1,text
    if 'sensitive_file' in et.lower() or any(x in t for x in ['/etc/passwd','/etc/shadow','.env','config','phpmyadmin','backup.sql','.git']):
        return 'CONFIGURATION_ACCESS','sample_field',1,text
    if et in ('DIR_ENUMERATION','WEB_PROBE','RECON','SCAN') or any(x in t for x in ['nmap','sqlmap','nikto','dirbuster','gobuster','union select','../']):
        if status == 404: return 'WEB_RECONNAISSANCE','sample_field',1,text
        return 'SUSPICIOUS_REQUEST','sample_field',1,text
    if status in (401,403) or action in ('DENY','BLOCKED','DROP') and 'ssh' not in t:
        return 'ACCESS_DENIED','sample_field',1,text
    if status == 404 and any(x in str(rec.get('path','')).lower() for x in ['admin','login','.env','wp','php','backup','config','.git']):
        return 'WEB_RECONNAISSANCE','sample_field',1,text
    if status == 404 and any(x in t for x in ['admin','login','.env','wp','php','backup','config','.git']):
        return 'WEB_RECONNAISSANCE','sample_field',1,text
    if status and status >= 500:
        return 'APPLICATION_ERROR','sample_field',1,text
    if et in ('FILE_ACCESS','DATA_ACCESS','HTTP_REQUEST') and status and status < 400:
        return 'NETWORK_RELATED','sample_field',0,text
    if 'firewall' in filename.lower() or action in ('ALLOW','DENY','DROP','BLOCKED'):
        return 'NETWORK_RELATED','sample_field',1 if action in ('DENY','DROP','BLOCKED') else 0,text
    cat,how,anom = weak_label(text or json.dumps(rec), 'sample')
    return cat,'sample_'+how,anom,text

for p in sorted(SAMPLE.rglob('*')):
    if not p.is_file() or p.suffix.lower() not in {'.log','.csv','.json','.txt'}: continue
    if p.name in {'scenario.json','scenario_metadata.json'}: continue
    source_meta.append({'name':f'sample_data/{p.relative_to(SAMPLE)}','sha256':sha256(p),'bytes':p.stat().st_size,'kind':'sample_data'})
    if p.suffix.lower()=='.csv':
        with p.open(encoding='utf-8',errors='replace',newline='') as f:
            for r in csv.DictReader(f):
                cat,how,anom,text = label_sample_record(r,p.name)
                add_row(rows,seen,text or ' '.join(str(v) for v in r.values() if v),cat,anom,'sample_data',how,str(r.get('event_type','')))
    elif p.suffix.lower()=='.json':
        try: payload=json.loads(p.read_text(encoding='utf-8',errors='replace'))
        except Exception: payload=[]
        items=payload if isinstance(payload,list) else [payload]
        for item in items:
            rec=item if isinstance(item,dict) else {'message':str(item)}
            cat,how,anom,text = label_sample_record(rec,p.name)
            add_row(rows,seen,text or json.dumps(rec,ensure_ascii=False),cat,anom,'sample_data',how,str(rec.get('event_type','')))
    else:
        for line in p.read_text(encoding='utf-8',errors='replace').splitlines():
            if not line.strip(): continue
            cat,how,anom=weak_label(line,'sample')
            add_row(rows,seen,line,cat,anom,'sample_data','sample_'+how)

# ---- Deterministic synthetic augmentation for rare classes ----
synthetic = [
    ('Accepted password for admin from 10.0.0.5 port 22 ssh2','AUTHENTICATION_SUCCESS',0),
    ('session opened for user root(uid=0) by login(uid=0)','AUTHENTICATION_SUCCESS',0),
    ('Accepted password for ubuntu from 192.168.1.10 port 22 ssh2','AUTHENTICATION_SUCCESS',0),
    ('User login successful for alice','AUTHENTICATION_SUCCESS',0),
    ('Failed password for invalid user admin from 203.0.113.10 port 22 ssh2','AUTHENTICATION_FAILURE',1),
    ('Failed password for root from 203.0.113.47 port 44510 ssh2','AUTHENTICATION_FAILURE',1),
    ('Possible break-in attempt! 203.0.113.47','AUTHENTICATION_FAILURE',1),
    ('reverse mapping checking getaddrinfo for unknown.example failed - POSSIBLE BREAK-IN ATTEMPT!','AUTHENTICATION_FAILURE',1),
    ('authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.47','AUTHENTICATION_FAILURE',1),
    ('sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash','PRIVILEGE_RELATED',1),
    ('GET /../../etc/passwd HTTP/1.1 403','CONFIGURATION_ACCESS',1),
    ('GET /.env HTTP/1.1 404','WEB_RECONNAISSANCE',1),
    ('GET /phpmyadmin/index.php HTTP/1.1 404','WEB_RECONNAISSANCE',1),
    ('GET /index.html HTTP/1.1 200','NETWORK_RELATED',0),
    ('GET /static/app.js HTTP/1.1 200','NETWORK_RELATED',0),
    ('GET /api/health HTTP/1.1 200','NETWORK_RELATED',0),
    ('GET /about.html HTTP/1.1 200 2103','NETWORK_RELATED',0),
    ('GET /contact.html HTTP/1.1 200 1854','NETWORK_RELATED',0),
    ('GET /products HTTP/1.1 200 4521 Mozilla/5.0','NETWORK_RELATED',0),
    ('POST /api/data HTTP/1.1 200 application/json','NETWORK_RELATED',0),
    ('POST /api/login HTTP/1.1 401 Unauthorized','ACCESS_DENIED',1),
    ('GET /admin HTTP/1.1 403 Forbidden','ACCESS_DENIED',1),
    ('GET /search?q=<script>alert(1)</script> HTTP/1.1 403','SUSPICIOUS_REQUEST',1),
    ('GET /login?user=admin%27+OR+1=1-- HTTP/1.1 400','SUSPICIOUS_REQUEST',1),
    ('Internal Server Error: database connection timeout','APPLICATION_ERROR',1),
]
for t,c,a in synthetic*60:
    add_row(rows,seen,t,c,a,'synthetic','synthetic')

out_csv = OUT_DIR/'hybrid_training_dataset.csv'
with out_csv.open('w',encoding='utf-8',newline='') as f:
    w=csv.DictWriter(f,fieldnames=['text','category','anomaly','source','label_method','raw_label'])
    w.writeheader(); w.writerows(rows)

manifest = {
    'generated_at': datetime.now(timezone.utc).isoformat(),
    'raw_sources': source_meta,
    'processed_file': str(out_csv.relative_to(BACKEND)),
    'processed_sha256': sha256(out_csv),
    'rows': len(rows),
    'category_counts': {k:sum(1 for r in rows if r['category']==k) for k in CATEGORIES},
    'notes': [
        'Raw files not modified.',
        'Sample_data labels use field-aware mapping where available; others weak-rule labeled.',
        'LogHub explicit labels used where present (BGL/Thunderbird/HDFS block labels).',
        'Anomaly=1 is training indicator, not confirmed attack ground truth.',
    ]
}
(OUT_DIR/'dataset_manifest.json').write_text(json.dumps(manifest, indent=2))
print(json.dumps({'rows':len(rows),'categories':manifest['category_counts']}, indent=2))

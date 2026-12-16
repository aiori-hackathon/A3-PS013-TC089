import { useEffect, useMemo, useState } from 'react'
import { api } from './api'
import type { GenRecord, Scenario, Job } from './types'

const VIGILANCE_WEB = import.meta.env.VITE_VIGILANCE_WEB || 'http://127.0.0.1:5173'

const DEFAULT_INV = localStorage.getItem('lg_investigation_id') || ''

function badge(status: string) {
  const s = status.toLowerCase()
  const color = s.includes('mismatch') || s.includes('error') || s.includes('critical') ? '#ef4444'
    : s.includes('match') || s.includes('completed') || s.includes('ok') ? '#22c55e'
    : s.includes('running') ? '#38bdf8' : '#f59e0b'
  return <span style={{color, fontWeight:700}}>{status}</span>
}

export default function App() {
  const [scenarios, setScenarios] = useState<Scenario[]>([])
  const [formats, setFormats] = useState<{id:string,label:string}[]>([])
  const [scenario, setScenario] = useState('brute_force')
  const [format, setFormat] = useState('syslog')
  const [volume, setVolume] = useState(20)
  const [rate, setRate] = useState(2)
  const [sourceName, setSourceName] = useState('ssh-auth-demo')
  const [tzHint, setTzHint] = useState('')
  const [refYear, setRefYear] = useState('')
  const [skewSeconds, setSkewSeconds] = useState('0')
  const pushMeta = {
    ...(tzHint ? { timezone_hint: tzHint } : {}),
    ...(refYear ? { reference_year: Number(refYear) } : {}),
    clock_skew_seconds: Number(skewSeconds || 0),
  }
  const [investigationId, setInvestigationId] = useState(DEFAULT_INV)
  const [records, setRecords] = useState<GenRecord[]>([])
  const [selected, setSelected] = useState<number>(0)
  const [jobs, setJobs] = useState<Job[]>([])
  const [status, setStatus] = useState('Ready.')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [pushResult, setPushResult] = useState<any>(null)
  const [tamperType, setTamperType] = useState('timestamp')
  const [tampered, setTampered] = useState<any>(null)
  const [tamperCheck, setTamperCheck] = useState<any>(null)
  const [config, setConfig] = useState<any>(null)
  const [investigations, setInvestigations] = useState<any[]>([])

  useEffect(() => { localStorage.setItem('lg_investigation_id', investigationId) }, [investigationId])

  async function load() {
    try {
      const [s, f, c, invs] = await Promise.all([api.scenarios(), api.formats(), api.config(), api.investigations().catch(()=>[])])
      setScenarios(s); setFormats(f.formats); setConfig(c); setInvestigations(invs)
      const sc = s.find(x=>x.id===scenario) || s[0]
      if (sc) { setScenario(sc.id); setFormat(sc.default_format === 'linux_audit' ? 'syslog' : sc.default_format); setVolume(sc.default_volume); setRate(sc.default_rate); }
    } catch (e:any) { setError(e.message) }
  }
  useEffect(() => { load() }, [])
  useEffect(() => {
    const t = setInterval(async () => { try { const r = await api.jobs(); setJobs(r.jobs) } catch {} }, 2000)
    return () => clearInterval(t)
  }, [])

  const selectedRecord = records[selected]

  async function onGenerate() {
    setLoading(true); setError(''); setPushResult(null)
    try {
      const r = await api.generate({ scenario, format, volume, rate_per_second: rate, source_name: sourceName })
      setRecords(r.records); setSelected(0); setStatus(`Generated ${r.count} ${r.format} records (${r.file_name}).`)
    } catch (e:any) { setError(e.message) } finally { setLoading(false) }
  }

  async function onExport() {
    setLoading(true); setError('')
    try {
      const r = await api.exportLogs({ scenario, format, volume, rate_per_second: rate, source_name: sourceName })
      setStatus(`Exported ${r.count} records to ${r.file_path}`)
    } catch (e:any) { setError(e.message) } finally { setLoading(false) }
  }

  async function onPush() {
    if (!investigationId) { setError('Set an Investigation ID from VIGILANCE first.'); return }
    if (!records.length) { setError('Generate records first.'); return }
    setLoading(true); setError('')
    try {
      const r = await api.push({ investigation_id: investigationId, source_name: sourceName, format, records, ...pushMeta })
      setPushResult(r)
      setStatus(`Pushed ${r.records_received} records to VIGILANCE. Evidence ${r.evidence_id} / sha256 ${r.sha256.slice(0,16)}...`)
    } catch (e:any) { setError(e.message) } finally { setLoading(false) }
  }

  async function onStartScenario() {
    if (!investigationId) { setError('Set an Investigation ID from VIGILANCE first.'); return }
    setLoading(true); setError('')
    try {
      const scenarioMeta = {
        ...(tzHint ? { timezone_hint: tzHint } : {}),
        ...(refYear ? { reference_year: Number(refYear) } : {}),
        clock_skew_seconds: Number(skewSeconds || 0),
      }
      const r = await api.start({ scenario, format, volume, rate_per_second: rate, source_name: sourceName, investigation_id: investigationId, batch_size: 5, ...scenarioMeta })
      setStatus(`Started scenario job ${r.job.id} (${r.count} records).`)
      const jr = await api.jobs(); setJobs(jr.jobs)
    } catch (e:any) { setError(e.message) } finally { setLoading(false) }
  }

  async function onTamper() {
    if (!selectedRecord) { setError('Select a record to tamper.'); return }
    setLoading(true); setError(''); setTamperCheck(null)
    try {
      const r = await api.tamper({ raw: selectedRecord.raw, tamper_type: tamperType, format: selectedRecord.format })
      setTampered(r)
      setStatus(`Tampered field "${r.field_changed}": ${String(r.before)} -> ${String(r.after)}`)
    } catch (e:any) { setError(e.message) } finally { setLoading(false) }
  }

  async function onPushTampered() {
    if (!investigationId) { setError('Set an Investigation ID from VIGILANCE first.'); return }
    if (!selectedRecord || !tampered) { setError('Generate + tamper a record first.'); return }
    setLoading(true); setError('')
    try {
      const r = await api.tamperPush({
        investigation_id: investigationId,
        source_name: sourceName + '-tamper',
        format: selectedRecord.format,
        original_raw: selectedRecord.raw,
        modified_raw: tampered.modified_raw,
        expected_original_hash: selectedRecord.sha256,
        metadata: { tamper_type: tampered.tamper_type, field_changed: tampered.field_changed, generator_event_id: selectedRecord.event_id },
        ...pushMeta
      })
      setTamperCheck(r)
      setStatus(`Tamper check: ${r.result}. actual=${r.recalculated_hash.slice(0,16)}... expected=${r.original_hash.slice(0,16)}...`)
    } catch (e:any) { setError(e.message) } finally { setLoading(false) }
  }

  const scenarioMeta = scenarios.find(s=>s.id===scenario)

  return (
    <div className="app">
      <header className="topbar">
        <div>
          <div className="eyebrow">Side tool — log generation &amp; tamper lab</div>
          <h1>Log Generator</h1>
          <div className="muted">Generate realistic logs locally and tamper with them to test detection. VIGILANCE is the main forensic platform; push streams into it when you want evidence custody.</div>
        </div>
        <div className="topbar-right">
          <a className="btn secondary" href={`${VIGILANCE_WEB}/live-feed`} target="_blank" rel="noreferrer">Open VIGILANCE Live Feed</a>
          <a className="btn secondary" href={`${VIGILANCE_WEB}/timeline`} target="_blank" rel="noreferrer">Open Timeline</a>
        </div>
      </header>

      {error && <div className="banner error">{error}</div>}
      <div className="banner info">{status}</div>

      <div className="grid">
        <section className="panel">
          <h2>1. Scenario & Format</h2>
          <label>Scenario
            <select value={scenario} onChange={e=>{ const id=e.target.value; setScenario(id); const sc=scenarios.find(x=>x.id===id); if(sc){ setFormat(sc.default_format==='linux_audit'?'syslog':sc.default_format); setVolume(sc.default_volume); setRate(sc.default_rate);} }}>
              {scenarios.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </label>
          {scenarioMeta && <div className="muted small">{scenarioMeta.description} <span className={`pill ${scenarioMeta.severity}`}>{scenarioMeta.severity}</span></div>}
          <label>Format
            <select value={format} onChange={e=>setFormat(e.target.value)}>
              {formats.map(f => <option key={f.id} value={f.id}>{f.label} ({f.id})</option>)}
            </select>
          </label>
          <div className="row">
            <label>Volume<input type="number" min={1} max={5000} value={volume} onChange={e=>setVolume(Number(e.target.value))} /></label>
            <label>Rate / sec<input type="number" min={0.1} step={0.1} value={rate} onChange={e=>setRate(Number(e.target.value))} /></label>
          </div>
            <label>Source name<input value={sourceName} onChange={e=>setSourceName(e.target.value)} /></label>
            <label>Timezone hint<input value={tzHint} onChange={e=>setTzHint(e.target.value)} placeholder="UTC" /></label>
            <label>Reference year<input type="number" min="1970" max="9999" value={refYear} onChange={e=>setRefYear(e.target.value)} placeholder="2024" /></label>
            <label>Clock skew seconds<input type="number" min="-86400" max="86400" value={skewSeconds} onChange={e=>setSkewSeconds(e.target.value)} placeholder="0" /></label>
            <label>VIGILANCE Investigation
            <select value={investigationId} onChange={e=>setInvestigationId(e.target.value)}>
              <option value="">Select an investigation…</option>
              {investigations.map((i:any)=><option key={i.id} value={i.id}>{i.name}</option>)}
            </select>
          </label>
          <label className="tiny">Or paste Investigation ID<input className="tiny" value={investigationId} onChange={e=>setInvestigationId(e.target.value)} placeholder="investigation UUID" /></label>
          <div className="actions">
            <button className="btn" disabled={loading} onClick={onGenerate}>Generate</button>
            <button className="btn secondary" disabled={loading} onClick={onExport}>Export file</button>
            <button className="btn" disabled={loading} onClick={onPush}>Push to VIGILANCE</button>
            <button className="btn warn" disabled={loading} onClick={onStartScenario}>Start Live Scenario</button>
          </div>
          {pushResult && <div className="result">Push result: evidence={pushResult.evidence_id} job={pushResult.job_id} status={pushResult.status} sha256=<code>{pushResult.sha256}</code></div>}
        </section>

        <section className="panel">
          <h2>2. Generated Records</h2>
          <div className="muted small">{records.length} records. Click one to inspect/tamper.</div>
          <div className="list">
            {records.map((r, i) => (
              <div key={r.event_id + i} className={`list-item ${i===selected?'active':''}`} onClick={()=>{setSelected(i); setTampered(null); setTamperCheck(null)}}>
                <div className="list-top"><span className={`pill ${r.severity}`}>{r.severity}</span> <span className="mono">{r.timestamp}</span></div>
                <div className="mono small truncate">{r.raw}</div>
                <div className="muted tiny">sha256: {r.sha256.slice(0,20)}...</div>
              </div>
            ))}
            {!records.length && <div className="muted">No records yet.</div>}
          </div>
        </section>

        <section className="panel">
          <h2>3. Tamper Lab</h2>
          {!selectedRecord && <div className="muted">Select a record.</div>}
          {selectedRecord && <>
            <div className="muted small">Original SHA-256</div>
            <code className="block">{selectedRecord.sha256}</code>
            <div className="muted small">Original raw</div>
            <pre className="block">{selectedRecord.raw}</pre>
            <label>Tamper type
              <select value={tamperType} onChange={e=>setTamperType(e.target.value)}>
                <option value="timestamp">Modify timestamp</option>
                <option value="username">Modify username</option>
                <option value="ip">Modify IP address</option>
                <option value="severity">Modify severity</option>
                <option value="message">Modify message</option>
                <option value="remove_line">Delete record (empty payload)</option>
              </select>
            </label>
            <div className="actions">
              <button className="btn warn" disabled={loading} onClick={onTamper}>Tamper Selected Record</button>
              <button className="btn danger" disabled={loading || !tampered} onClick={onPushTampered}>Send Tampered to VIGILANCE</button>
            </div>
            {tampered && <>
              <div className="muted small">Modified raw</div>
              <pre className="block">{tampered.modified_raw || '<empty / deleted>'}</pre>
              <div className="row">
                <div><div className="muted small">Original hash</div><code className="block small">{tampered.original_hash}</code></div>
                <div><div className="muted small">Modified hash</div><code className="block small">{tampered.modified_hash}</code></div>
              </div>
              <div className="result">Changed: <b>{String(tampered.changed)}</b> (field: {tampered.field_changed}, {String(tampered.before)} → {String(tampered.after)})</div>
            </>}
            {tamperCheck && <div className={`result ${tamperCheck.tampered ? 'bad':'good'}`}>
              <div>VIGILANCE result: {badge(tamperCheck.result)} {tamperCheck.tampered ? '(tampered)' : '(not tampered)'}</div>
              <div className="small">expected(original): <code>{tamperCheck.original_hash}</code></div>
              <div className="small">actual(received): <code>{tamperCheck.recalculated_hash}</code></div>
              <div className="small">evidence: {tamperCheck.evidence_id} job: {tamperCheck.job_id}</div>
              <div className="small">{tamperCheck.notes}</div>
            </div>}
          </>}
        </section>

        <section className="panel">
          <h2>4. Live Scenario Jobs</h2>
          <div className="muted small">Streaming jobs push batches into VIGILANCE in real time.</div>
          <div className="list">
            {jobs.map(j => (
              <div key={j.id} className="list-item">
                <div className="list-top"><b>{j.scenario}</b> <span>{badge(j.status)}</span></div>
                <div className="muted small">{j.source} / {j.format} / {j.sent}/{j.total} sent @ {j.rate_per_second}/s</div>
                {j.last_hash && <div className="tiny mono">last hash: {j.last_hash.slice(0,24)}...</div>}
                {j.last_error && <div className="tiny" style={{color:'#ef4444'}}>{j.last_error}</div>}
                <div className="actions">
                  <button className="btn secondary small" onClick={()=>api.pause(j.id)}>Pause</button>
                  <button className="btn secondary small" onClick={()=>api.resume(j.id)}>Resume</button>
                  <button className="btn secondary small" onClick={()=>api.stop(j.id)}>Stop</button>
                </div>
              </div>
            ))}
            {!jobs.length && <div className="muted">No jobs.</div>}
          </div>
          <h3 style={{marginTop:16}}>Verification</h3>
          <div className="muted small">
            Push (optional) sends sealed batches into VIGILANCE for evidence custody. Open VIGILANCE Live Feed / Timeline to view all investigations. Tamper check stores a VIGILANCE IntegrityVerification result (MATCH/MISMATCH).
          </div>
          <div className="muted tiny" style={{marginTop:8}}>Push target (VIGILANCE API): {config?.vigilance_api_base || 'http://127.0.0.1:8000/api'}</div>
        </section>
      </div>
    </div>
  )
}

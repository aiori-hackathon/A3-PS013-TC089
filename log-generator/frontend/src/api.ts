import type { GenerateResponse, GenRecord, Scenario, Job } from './types'

const BASE = import.meta.env.VITE_GENERATOR_API || 'http://127.0.0.1:8100/api'

async function j<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const t = await res.text()
    throw new Error(t || res.statusText)
  }
  return res.json()
}

export const api = {
  health: () => fetch(`${BASE}/health`).then(r => j<any>(r)),
  scenarios: () => fetch(`${BASE}/scenarios`).then(r => j<Scenario[]>(r)),
  formats: () => fetch(`${BASE}/formats`).then(r => j<{formats:{id:string,label:string}[]}>(r)),
  generate: (body: any) => fetch(`${BASE}/generate`, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(r=>j<GenerateResponse>(r)),
  exportLogs: (body: any) => fetch(`${BASE}/export`, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(r=>j<any>(r)),
  push: (body: any) => fetch(`${BASE}/push/vigilance`, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(r=>j<any>(r)),
  tamper: (body: any) => fetch(`${BASE}/tamper`, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(r=>j<any>(r)),
  tamperPush: (body: any) => fetch(`${BASE}/tamper/push`, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(r=>j<any>(r)),
  start: (body: any) => fetch(`${BASE}/scenario/start`, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)}).then(r=>j<any>(r)),
  pause: (id: string) => fetch(`${BASE}/scenario/pause/${id}`, {method:'POST'}).then(r=>j<any>(r)),
  resume: (id: string) => fetch(`${BASE}/scenario/resume/${id}`, {method:'POST'}).then(r=>j<any>(r)),
  stop: (id: string) => fetch(`${BASE}/scenario/stop/${id}`, {method:'POST'}).then(r=>j<any>(r)),
  jobs: () => fetch(`${BASE}/scenario/jobs`).then(r=>j<{jobs:Job[]}>(r)),
  config: () => fetch(`${BASE}/config`).then(r=>j<any>(r)),
  investigations: () => fetch(`${BASE}/investigations`).then(r=>j<any[]>(r)),
}
export type { GenRecord }

export type Scenario = { id: string; name: string; description: string; severity: string; default_format: string; default_rate: number; default_volume: number }
export type GenRecord = { event_id: string; raw: string; format: string; source: string; timestamp: string; scenario: string; severity: string; sha256: string; metadata?: any }
export type GenerateResponse = { batch_id: string; scenario: string; format: string; source_name: string; count: number; records: GenRecord[]; file_name: string; file_path: string }
export type Job = { id: string; status: string; scenario: string; source: string; format: string; rate_per_second: number; total: number; sent: number; last_hash?: string; last_error?: string; evidence_ids: string[]; created_at: string }

import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Bot, Sparkles, Send, ShieldCheck, AlertTriangle, BrainCircuit } from 'lucide-react';
import toast from 'react-hot-toast';
import { useInvestigations } from '../hooks/useInvestigations';
import { aiApi, assistantApi } from '../services/api';
import type { AIModelStatus, AIInsights, AssistantResponse } from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Select } from '../components/ui/Select';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';

const suggestions = [
  'What happened in this case?',
  'What should I do next?',
  'Which source IPs are highest risk?',
  'How safe is the evidence?',
  'Summarize the critical alerts',
];

interface ChatMessage {
  id: number;
  role: 'user' | 'assistant';
  text: string;
  response?: AssistantResponse;
}

const AIAssistantPage: React.FC = () => {
  const navigate = useNavigate();
  const {
    investigations,
    activeInvestigationId,
    activeInvestigation,
    selectActiveInvestigation,
    loading: loadingCases,
  } = useInvestigations();
  const [model, setModel] = useState<AIModelStatus | null>(null);
  const [insights, setInsights] = useState<AIInsights | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [question, setQuestion] = useState('');
  const [loadingInsights, setLoadingInsights] = useState(true);
  const [asking, setAsking] = useState(false);

  const loadModelStatus = useCallback(async () => {
    try {
      const res = await aiApi.status();
      setModel(res.data);
    } catch {
      toast.error('Failed to load local model status');
    }
  }, []);

  const loadInsights = useCallback(async () => {
    if (!activeInvestigationId) {
      setInsights(null);
      setLoadingInsights(false);
      return;
    }
    setLoadingInsights(true);
    try {
      const res = await aiApi.insights(activeInvestigationId);
      setInsights(res.data);
    } catch {
      setInsights(null);
      toast.error('Failed to load AI intelligence for this case');
    } finally {
      setLoadingInsights(false);
    }
  }, [activeInvestigationId]);

  useEffect(() => {
    loadModelStatus();
  }, [loadModelStatus]);

  useEffect(() => {
    loadInsights();
  }, [loadInsights]);

  const ask = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed) return;
    if (!activeInvestigationId) {
      toast.error('Select or load an investigation first');
      return;
    }
    const userMessage: ChatMessage = {
      id: Date.now(),
      role: 'user',
      text: trimmed,
    };
    setMessages((prev) => [...prev, userMessage]);
    setAsking(true);
    try {
      const res = await assistantApi.query({
        investigation_id: activeInvestigationId,
        question: trimmed,
      });
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: 'assistant',
          text: res.data.answer,
          response: res.data,
        },
      ]);
      setQuestion('');
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: 'assistant',
          text: detail || 'I could not answer because this case is unavailable.',
        },
      ]);
      toast.error(detail || 'Assistant could not answer from this case');
    } finally {
      setAsking(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-[#1e293b]">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center gap-2">
            <Bot className="w-5 h-5 text-sky-400" />
            AI INVESTIGATION ASSISTANT
          </h1>
          <p className="text-xs text-slate-400 mt-0.5 font-mono">
            TRAINED ANOMALY MODEL + GROUNDED CASE ANSWERS · MODEL-BASED DETECTION ACTIVE
          </p>
        </div>
        {model && (
          <div className="flex items-center gap-2 flex-wrap">
            <Badge variant={model.ready ? 'MATCH' : 'MISMATCH'} label={model.ready ? 'MODEL READY' : 'MODEL OFFLINE'} size="sm" />
            <Badge label={model.model.toUpperCase()} size="sm" />
            <Badge variant={model.detector_ready ? 'MATCH' : 'MISMATCH'} label={model.detector_ready ? 'DETECTOR READY' : 'DETECTOR OFFLINE'} size="sm" />
            <Badge label={model.detector_model.toUpperCase()} size="sm" />
          </div>
        )}
      </div>

      <Card className="flex flex-col sm:flex-row sm:items-end gap-4">
        <div className="sm:w-96">
          <Select
            label="Active case"
            value={activeInvestigationId}
            options={[
              { value: '', label: loadingCases ? 'Loading cases...' : 'Select an investigation' },
              ...investigations.map((item) => ({
                value: item.id,
                label: item.name || item.id,
              })),
            ]}
            onChange={(e) => {
              selectActiveInvestigation(e.target.value);
              setMessages([]);
              setInsights(null);
            }}
            helperText={activeInvestigation ? `Grounded in ${activeInvestigation.name}` : 'Answers use only the selected case'}
          />
        </div>
        {!activeInvestigation && !loadingCases && (
          <Button
            variant="outline"
            size="sm"
            onClick={() => navigate('/investigations')}
          >
            Load a case
          </Button>
        )}
      </Card>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card className="lg:col-span-1 space-y-4">
          <CardHeader title="Model Telemetry" subtitle="Offline-first AI layer" />
          {model ? (
            <div className="space-y-3 text-xs font-mono">
              <div className="flex justify-between border-b border-[#1e293b] pb-2">
                <span className="text-slate-500">ENGINE</span>
                <span className="text-slate-200">{model.model}</span>
              </div>
              <div className="flex justify-between border-b border-[#1e293b] pb-2">
                <span className="text-slate-500">TRAINING SAMPLES</span>
                <span className="text-sky-400">{model.training_samples}</span>
              </div>
              <div className="flex justify-between border-b border-[#1e293b] pb-2">
                <span className="text-slate-500">RULE OVERRIDE</span>
                <span className={model.override_enabled ? 'text-amber-400' : 'text-emerald-400'}>
                  {model.override_enabled ? 'ENABLED' : 'SUGGESTIONS ONLY'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">MIN CONFIDENCE</span>
                <span className="text-slate-200">{model.min_confidence.toFixed(2)}</span>
              </div>
              {model.error && (
                <div className="bg-red-950/30 border border-red-900/60 rounded p-2 text-red-300">
                  {model.error}
                </div>
              )}
              <div className="pt-2">
                <span className="text-slate-500 block mb-2">CATEGORIES</span>
                <div className="flex flex-wrap gap-1.5">
                  {model.categories.map((category) => (
                    <Badge key={category} label={category} size="sm" />
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <LoadingSpinner label="Loading model status" />
          )}
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader title="Case Intelligence" subtitle="AI suggestions remain explainable and reversible" />
          {loadingInsights ? (
            <LoadingSpinner label="Analyzing case telemetry" />
          ) : !insights ? (
            <div className="text-sm text-slate-500">Select an investigation to view AI insights.</div>
          ) : (
            <div className="space-y-4">
              <div className="flex items-start gap-3 bg-[#0a0e1a] border border-[#1e293b] rounded-md p-4">
                <BrainCircuit className="w-5 h-5 text-sky-400 shrink-0 mt-0.5" />
                <div>
                  <div className="text-xs uppercase tracking-wider text-slate-500 mb-1">SUMMARY</div>
                  <p className="text-sm text-slate-300 leading-relaxed">{insights.summary}</p>
                  <p className="text-xs font-mono text-slate-500 mt-2">
                    {insights.analyzed_events} events analyzed · {insights.available ? 'available' : 'unavailable'}
                  </p>
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <div className="text-xs uppercase tracking-wider text-slate-500 mb-2">SUGGESTED CATEGORIES</div>
                  <div className="space-y-1.5">
                    {insights.suggested_categories.length === 0 ? (
                      <div className="text-xs text-slate-500">No AI categories yet.</div>
                    ) : (
                      insights.suggested_categories.slice(0, 6).map((item) => (
                        <div key={item.category} className="flex justify-between text-xs font-mono bg-[#0d1117] border border-[#1e293b] rounded px-3 py-2">
                          <span className="text-slate-300">{item.category}</span>
                          <span className="text-sky-400">{item.count}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-xs uppercase tracking-wider text-slate-500 mb-2">ANOMALY SIGNALS</div>
                  <div className="space-y-1.5">
                    {insights.anomalies.length === 0 ? (
                      <div className="text-xs text-slate-500">No anomaly signals detected.</div>
                    ) : (
                      insights.anomalies.slice(0, 4).map((item) => (
                        <div key={item.source_ip} className="bg-[#0d1117] border border-[#1e293b] rounded px-3 py-2">
                          <div className="flex justify-between text-xs font-mono">
                            <span className="text-slate-200">{item.source_ip}</span>
                            <span className="text-amber-400">{item.anomaly_score.toFixed(2)}</span>
                          </div>
                          <div className="text-[11px] text-slate-500 mt-1">{item.reason}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Ask the Case"
          subtitle="Answers are grounded in the active investigation and include citations"
          action={<Badge variant="INFO" label="GROUNDED" size="sm" />}
        />
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {suggestions.map((item) => (
              <button
                key={item}
                type="button"
                onClick={() => ask(item)}
                disabled={asking}
                className="text-xs font-mono text-slate-300 bg-[#0d1117] border border-[#1e293b] hover:border-sky-500/60 hover:text-sky-300 rounded-full px-3 py-1.5 transition-colors disabled:opacity-50"
              >
                {item}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              ask(question);
            }}
            className="flex items-center gap-2"
          >
            <input
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder={activeInvestigation ? 'Ask about alerts, IPs, triage, or evidence safety...' : 'Select a case above to start asking...'}
              className="flex-1 bg-[#0d1117] border border-[#1e293b] text-slate-200 text-sm rounded-md px-3 py-2.5 focus:outline-none focus:border-sky-500"
            />
            <Button type="submit" loading={asking} icon={<Send className="w-3.5 h-3.5" />}>
              Ask
            </Button>
          </form>

          {messages.length === 0 ? (
            <div className="text-sm text-slate-500 bg-[#0a0e1a] border border-[#1e293b] rounded-md p-4">
              Ask a question to start a grounded conversation about the selected case.
            </div>
          ) : (
            <div className="space-y-3 max-h-[420px] overflow-y-auto pr-1">
              {messages.map((message) => (
                <div
                  key={message.id}
                  className={
                    message.role === 'user'
                      ? 'bg-sky-950/30 border border-sky-900/60 rounded-md p-3 ml-8'
                      : 'bg-[#0a0e1a] border border-[#1e293b] rounded-md p-3 mr-8 space-y-3'
                  }
                >
                  <div className="flex items-center gap-2 flex-wrap">
                    {message.role === 'assistant' && <Sparkles className="w-3.5 h-3.5 text-sky-400" />}
                    <span className="text-[11px] uppercase tracking-wider text-slate-500">
                      {message.role === 'user' ? 'YOU' : 'ASSISTANT'}
                    </span>
                    {message.response && (
                      <>
                        <Badge label={message.response.provider.toUpperCase()} size="sm" />
                        <Badge
                          variant={message.response.grounded ? 'MATCH' : 'MISMATCH'}
                          label={message.response.grounded ? 'GROUNDED' : 'UNGROUNDED'}
                          size="sm"
                        />
                      </>
                    )}
                  </div>
                  <p className="text-sm text-slate-300 leading-relaxed">{message.text}</p>
                  {message.response && message.response.citations.length > 0 && (
                    <div className="border-t border-[#1e293b] pt-3">
                      <div className="text-[11px] uppercase tracking-wider text-slate-500 mb-2 flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                        SUPPORTING CASE OBJECTS
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {message.response.citations.map((citation, index) => (
                          <Badge key={`${citation.id}-${index}`} label={citation.label} size="sm" />
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ))}
              {asking && <LoadingSpinner label="Grounding answer in case evidence" />}
            </div>
          )}

          <div className="flex items-start gap-2 text-xs text-slate-500 font-mono">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-500 shrink-0 mt-0.5" />
            The assistant never replaces the trained detector or human review. If the local model is unavailable, case facts remain authoritative.
          </div>
        </div>
      </Card>
    </div>
  );
};

export default AIAssistantPage;

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { formatCents, parseDollars } from "./money.js";

const API = "/api";

async function fetchJson(path, options) {
  const response = await fetch(`${API}${path}`, options);
  if (!response.ok) {
    const text = await response.text();
    throw new Error(`${response.status}: ${text}`);
  }
  return response.json();
}

const STATUS_ORDER = ["AWAITING_APPROVAL", "BLOCKED", "DUPLICATE_EXCEPTION", "BUDGET_EXCEEDED", "POSTED", "REJECTED", "SHADOW_POSTED", "FAILED"];

function StatusBadge({ status }) {
  return <span className={`badge badge-${status}`}>{status}</span>;
}

function RunList({ runs, selected, onSelect, filter, setFilter }) {
  const visible = runs.filter((run) => !filter || run.status === filter);
  return (
    <aside className="runs">
      <div className="runs-header">
        <h2>Runs</h2>
        <select value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter by status">
          <option value="">All statuses</option>
          {STATUS_ORDER.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>
      <ul>
        {visible.map((run) => (
          <li key={run.run_id}>
            <button className={selected === run.run_id ? "run selected" : "run"} onClick={() => onSelect(run.run_id)}>
              <span className="invoice">{run.invoice_id}</span>
              <StatusBadge status={run.status} />
              <span className="meta">
                {run.execution_path} · {run.cloud_provider} · {run.llm_calls} LLM calls
              </span>
            </button>
          </li>
        ))}
        {visible.length === 0 && <li className="empty">No runs match this filter.</li>}
      </ul>
    </aside>
  );
}

function Legs({ legs }) {
  if (!legs || legs.length === 0) return null;
  return (
    <table className="legs">
      <thead>
        <tr>
          <th>Leg</th>
          <th>Debit</th>
          <th>Credit</th>
          <th>Amount</th>
          <th>Memo</th>
        </tr>
      </thead>
      <tbody>
        {legs.map((leg) => (
          <tr key={`${leg.leg_idx}-${leg.debit_account}-${leg.credit_account}`}>
            <td>{leg.leg_idx}</td>
            <td>{leg.debit_account}</td>
            <td>{leg.credit_account}</td>
            <td>{formatCents(leg.amount_cents)}</td>
            <td>{leg.memo}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function lineDollars(line) {
  const cents = line.debit_cents || line.credit_cents || 0;
  return (cents / 100).toFixed(2);
}

function ApprovalPanel({ trace, onDone, notice, setNotice }) {
  const run = trace.run;
  const proposed = trace.run.outcome?.amount_cents ?? 0;
  const draftLines = trace.drafts?.[0]?.draft?.lines ?? [];
  const [amount, setAmount] = useState(proposed ? (proposed / 100).toFixed(2) : "");
  const [lineAmounts, setLineAmounts] = useState(() => draftLines.map(lineDollars));
  const [customLines, setCustomLines] = useState(false);
  const [reviewer, setReviewer] = useState("controller@example.com");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setAmount(proposed ? (proposed / 100).toFixed(2) : "");
    setLineAmounts(draftLines.map(lineDollars));
    setCustomLines(false);
  }, [run.run_id, proposed]);

  const editLine = (idx, value) => {
    const next = lineAmounts.slice();
    next[idx] = value;
    setLineAmounts(next);
    setCustomLines(true);
    const sum = draftLines.reduce((total, line, index) => {
      if (!line.debit_cents) return total;
      const parsed = String(next[index]).trim() === "" ? 0 : parseDollars(next[index]);
      return total + (parsed || 0);
    }, 0);
    setAmount((sum / 100).toFixed(2));
  };

  const editTotal = (value) => {
    setAmount(value);
    setCustomLines(false);
    setLineAmounts(draftLines.map(lineDollars));
  };

  const submit = async (decision) => {
    const body = { reviewer, decision };
    if (decision === "approve") {
      if (customLines && draftLines.length > 0) {
        const lines = [];
        for (let idx = 0; idx < draftLines.length; idx += 1) {
          const line = draftLines[idx];
          const raw = String(lineAmounts[idx] ?? "").trim();
          const cents = raw === "" ? 0 : parseDollars(raw);
          if (cents === null) {
            setNotice("Each line amount must be dollars with at most two decimal places.");
            return;
          }
          lines.push({
            account_code: line.account_code,
            debit_cents: line.debit_cents ? cents : 0,
            credit_cents: line.credit_cents ? cents : 0,
            memo: line.memo || "",
          });
        }
        body.lines = lines;
        body.approved_amount_cents = lines.reduce((total, line) => total + line.debit_cents, 0);
      } else {
        const cents = parseDollars(amount);
        if (cents === null) {
          setNotice("Enter the approved amount in dollars, for example 2300.00");
          return;
        }
        body.approved_amount_cents = cents;
      }
    }
    setBusy(true);
    try {
      const result = await fetchJson(`/runs/${run.run_id}/resume`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      setNotice(`Run is now ${result.status}.`);
      onDone();
    } catch (err) {
      setNotice(String(err.message || err));
    } finally {
      setBusy(false);
    }
  };

  if (run.status !== "AWAITING_APPROVAL") return null;
  const pending = trace.run.outcome?.pending ?? [];
  const holdSeconds = trace.run.outcome?.hold_timeout_seconds;
  return (
    <section className="approval">
      <h3>Human takeover</h3>
      <p>
        Proposed amount {formatCents(proposed)} held in {pending.length} TigerBeetle pending transfer(s):{" "}
        <code>{pending.join(", ") || "none"}</code>
      </p>
      {holdSeconds ? (
        <p className="reason">
          The hold expires after {holdSeconds} seconds and the funds release. This run stays awaiting a decision
          until you resume or reject it.
        </p>
      ) : null}
      <p className="reason">Reason: {trace.run.outcome?.reason}</p>
      <Legs legs={trace.run.outcome?.legs} />
      {draftLines.length > 0 && (
        <table className="legs line-editor">
          <thead>
            <tr>
              <th>Account</th>
              <th>Side</th>
              <th>Amount (USD)</th>
            </tr>
          </thead>
          <tbody>
            {draftLines.map((line, idx) => (
              <tr key={`${line.account_code}-${idx}`}>
                <td>{line.account_code}</td>
                <td>{line.debit_cents ? "Debit" : "Credit"}</td>
                <td>
                  <input
                    aria-label={`Amount for account ${line.account_code}`}
                    value={lineAmounts[idx] ?? ""}
                    onChange={(e) => editLine(idx, e.target.value)}
                    inputMode="decimal"
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="reason">
        Leave the lines unchanged to scale every line to the approved total. Edit a line to set that amount yourself;
        the verifier checks the edited entry before the hold is released.
      </p>
      {customLines && (
        <button type="button" className="secondary" onClick={() => editTotal(proposed ? (proposed / 100).toFixed(2) : "")}>
          Scale from the approved total instead
        </button>
      )}
      <div className="approval-form">
        <label>
          Approved amount (USD)
          <input value={amount} onChange={(e) => editTotal(e.target.value)} inputMode="decimal" disabled={customLines} />
        </label>
        <label>
          Reviewer
          <input value={reviewer} onChange={(e) => setReviewer(e.target.value)} />
        </label>
        <button disabled={busy || pending.length === 0} onClick={() => submit("approve")}>
          Resume
        </button>
        <button disabled={busy} className="secondary" onClick={() => submit("reject")}>
          Reject
        </button>
      </div>
    </section>
  );
}

function TraceView({ trace, onDone, notice, setNotice }) {
  if (!trace) return <p className="empty">Select a run to inspect its trace.</p>;
  const run = trace.run;
  return (
    <section className="trace">
      <header className="trace-header">
        <h2>
          {run.invoice_id} <StatusBadge status={run.status} />
        </h2>
        <dl className="facts">
          <div>
            <dt>Run</dt>
            <dd>{run.run_id}</dd>
          </div>
          <div>
            <dt>Path</dt>
            <dd>{run.execution_path}</dd>
          </div>
          <div>
            <dt>Vendor</dt>
            <dd>{run.vendor_id}</dd>
          </div>
          <div>
            <dt>LLM calls / tokens</dt>
            <dd>
              {run.llm_calls} / {run.total_tokens}
            </dd>
          </div>
          <div>
            <dt>Cost</dt>
            <dd>${run.total_cost_usd}</dd>
          </div>
          <div>
            <dt>Prompt</dt>
            <dd>
              {run.prompt_version} <code>{(run.prompt_sha256 || "").slice(0, 12)}</code>
            </dd>
          </div>
          <div>
            <dt>Policy</dt>
            <dd>
              {run.policy_version} <code>{(run.policy_sha256 || "").slice(0, 12)}</code>
            </dd>
          </div>
          <div>
            <dt>Trace</dt>
            <dd>
              <code>{run.trace_id || "n/a"}</code>
            </dd>
          </div>
        </dl>
      </header>

      {notice && <p className="message">{notice}</p>}
      <ApprovalPanel trace={trace} onDone={onDone} notice={notice} setNotice={setNotice} />

      <h3>Outcome</h3>
      <Legs legs={run.outcome?.legs} />
      <pre className="json">{JSON.stringify(run.outcome, null, 2)}</pre>

      {trace.duplicate_exceptions.length > 0 && (
        <>
          <h3>Duplicate exceptions</h3>
          {trace.duplicate_exceptions.map((d) => (
            <p key={d.exception_id}>
              Cites original invoice <strong>{d.original_invoice_id}</strong>, voucher <strong>{d.original_voucher_id}</strong>
            </p>
          ))}
        </>
      )}

      <h3>Drafts and verifier evidence</h3>
      {trace.drafts.length === 0 && <p className="empty">No drafts for this run.</p>}
      {trace.drafts.map((d) => (
        <div key={d.draft_id} className="draft">
          <p>
            Draft <code>{d.draft_id}</code>: {d.verified ? "verifier passed" : "verifier failed"}
          </p>
          <table className="legs">
            <thead>
              <tr>
                <th>Account</th>
                <th>Debit</th>
                <th>Credit</th>
                <th>Memo</th>
              </tr>
            </thead>
            <tbody>
              {d.draft.lines.map((line, idx) => (
                <tr key={idx}>
                  <td>{line.account_code}</td>
                  <td>{line.debit_cents ? formatCents(line.debit_cents) : ""}</td>
                  <td>{line.credit_cents ? formatCents(line.credit_cents) : ""}</td>
                  <td>{line.memo}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="reason">{d.draft.rationale}</p>
          <ul className="provenance">
            {d.draft.provenance.map((p, idx) => (
              <li key={idx}>
                {p.source_type} {p.record_id}: {p.excerpt}
              </li>
            ))}
          </ul>
          <ul className="checks">
            {(d.verifier.checks || []).map((c) => (
              <li key={c.check} className={c.passed ? "ok" : "bad"}>
                {c.passed ? "✓" : "✗"} {c.check} {c.detail}
              </li>
            ))}
          </ul>
        </div>
      ))}

      <h3>Checkpoints</h3>
      <ol className="timeline">
        {trace.checkpoints.map((c) => (
          <li key={c.checkpoint_id}>
            <details>
              <summary>
                #{c.step_num} {c.node_name} <span className="meta">{c.created_at}</span>
                {c.pending_tb_transfer_ids.length > 0 && <span className="meta"> pending: {c.pending_tb_transfer_ids.join(", ")}</span>}
              </summary>
              {c.human_override && <pre className="json">override: {JSON.stringify(c.human_override, null, 2)}</pre>}
              <pre className="json">{JSON.stringify(c.state, null, 2)}</pre>
            </details>
          </li>
        ))}
      </ol>

      <h3>Audit events</h3>
      <table className="events">
        <thead>
          <tr>
            <th>Time</th>
            <th>Event</th>
            <th>Actor</th>
            <th>Tool</th>
            <th>Decision</th>
          </tr>
        </thead>
        <tbody>
          {trace.audit_events.map((e) => (
            <tr key={e.event_id} className={e.event_type.startsWith("SECURITY") ? "security" : ""}>
              <td>{e.created_at}</td>
              <td>{e.event_type}</td>
              <td>{e.actor}</td>
              <td>{e.tool_name}</td>
              <td>{e.decision}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <h3>Ledger postings</h3>
      {trace.postings.length === 0 && <p className="empty">No ledger postings for this run.</p>}
      {trace.postings.map((p) => (
        <div key={p.posting_id}>
          <p>
            {p.kind} {p.status} {formatCents(p.amount_cents)} · voucher {p.voucher_id} · transfers <code>{p.transfer_ids.join(", ")}</code>
          </p>
          <Legs legs={p.legs} />
        </div>
      ))}
    </section>
  );
}

export default function App() {
  const [runs, setRuns] = useState([]);
  const [selected, setSelected] = useState(null);
  const [trace, setTrace] = useState(null);
  const [filter, setFilter] = useState("");
  const [error, setError] = useState("");
  const [ready, setReady] = useState(null);
  const [notice, setNotice] = useState("");

  const loadRuns = useCallback(async () => {
    try {
      const data = await fetchJson("/runs?limit=500");
      setRuns(data.runs);
      setError("");
    } catch (err) {
      setError(`Could not load runs: ${err.message}`);
    }
  }, []);

  const loadTrace = useCallback(async (runId) => {
    if (!runId) return;
    try {
      const data = await fetchJson(`/runs/${runId}/trace`);
      data.run.outcome = JSON.parse(data.run.outcome_json || "{}");
      setTrace(data);
    } catch (err) {
      setError(`Could not load trace: ${err.message}`);
    }
  }, []);

  useEffect(() => {
    loadRuns();
    fetch(`${API}/readyz`)
      .then((r) => r.json())
      .then(setReady)
      .catch(() => setReady({ status: "unreachable" }));
    const timer = setInterval(loadRuns, 5000);
    return () => clearInterval(timer);
  }, [loadRuns]);

  useEffect(() => {
    setNotice("");
    loadTrace(selected);
  }, [selected, loadTrace]);

  const refresh = () => {
    loadRuns();
    loadTrace(selected);
  };

  const counts = useMemo(() => {
    const acc = {};
    runs.forEach((r) => {
      acc[r.status] = (acc[r.status] || 0) + 1;
    });
    return acc;
  }, [runs]);

  return (
    <div className="app">
      <header className="topbar">
        <h1>LedgerGuard Trace Inspector</h1>
        <span className="meta">
          Readiness: {ready ? ready.status : "checking"} · {runs.length} runs · awaiting approval {counts.AWAITING_APPROVAL || 0} · blocked{" "}
          {counts.BLOCKED || 0}
        </span>
        <button className="secondary" onClick={refresh}>
          Refresh
        </button>
      </header>
      {error && <p className="error">{error}</p>}
      <main className="layout">
        <RunList runs={runs} selected={selected} onSelect={setSelected} filter={filter} setFilter={setFilter} />
        <TraceView trace={trace} onDone={refresh} notice={notice} setNotice={setNotice} />
      </main>
    </div>
  );
}

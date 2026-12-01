import { useState } from 'react';
import { useApp } from '../context';
import { useLoad } from '../useLoad';
import { ErrorText, fmt, Loading } from './common';

interface Entry {
  id: string;
  actorId: string | null;
  action: string;
  outcome: string;
  recordedAt: string;
}

const outcomes: Record<string, string> = {
  success: 'успех',
  denied: 'отказ',
  failed: 'ошибка',
};

/** A12: sanitized audit, newest first, paged by time (no targets or reasons). */
export function Audit() {
  const { api } = useApp();
  const [action, setAction] = useState('');
  const [before, setBefore] = useState<string | null>(null);
  const q = new URLSearchParams();
  if (/^[a-z_.]{1,64}$/.test(action)) q.set('action', action);
  if (before) q.set('before', before);
  const path = '/audit' + (q.size ? `?${q.toString()}` : '');
  const page = useLoad(path, () => api.request<{ data: Entry[] }>(path));
  const rows = page.data?.data ?? [];
  return (
    <>
      <h1>Аудит</h1>
      <div className="toolbar">
        <label>
          Действие
          <input
            placeholder="например, draft.publish"
            value={action}
            onChange={(e) => {
              setBefore(null);
              setAction(e.target.value.trim());
            }}
          />
        </label>
        {before && (
          <button type="button" onClick={() => setBefore(null)}>
            К последним
          </button>
        )}
      </div>
      <ErrorText text={page.error} />
      <Loading what={page.data} />
      {page.data && rows.length === 0 && <p>Записей нет.</p>}
      {rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Время</th>
              <th>Действие</th>
              <th>Итог</th>
              <th>Кто</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>{fmt(r.recordedAt)}</td>
                <td>
                  <code>{r.action}</code>
                </td>
                <td>{outcomes[r.outcome] ?? r.outcome}</td>
                <td>{r.actorId ? r.actorId.slice(0, 8) : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rows.length === 100 && (
        <button
          type="button"
          onClick={() => setBefore(rows[rows.length - 1]!.recordedAt)}
        >
          Раньше
        </button>
      )}
    </>
  );
}

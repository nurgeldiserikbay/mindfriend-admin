import { useState } from 'react';
import { hasRole, useApp } from '../context';
import { statusNames } from '../messages';
import { useLoad } from '../useLoad';
import { ErrorText, Loading } from './common';

export interface DraftRow {
  id: string;
  revision: number;
  hash: string;
  status: string;
}

/** A03: draft list with a status filter. */
export function Drafts() {
  const { api, session } = useApp();
  const [status, setStatus] = useState('');
  const path =
    '/drafts' + (status ? `?status=${encodeURIComponent(status)}` : '');
  const list = useLoad(path, () => api.request<{ data: DraftRow[] }>(path));
  return (
    <>
      <h1>Контент</h1>
      <div className="toolbar">
        <label>
          Статус
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">Все</option>
            {Object.entries(statusNames).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        {hasRole(session, 'editor') && (
          <a className="button" href="#/drafts/new">
            Новый черновик
          </a>
        )}
      </div>
      <ErrorText text={list.error} />
      <Loading what={list.data} />
      {list.data && list.data.data.length === 0 && <p>Черновиков нет.</p>}
      {list.data && list.data.data.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Черновик</th>
              <th>Ревизия</th>
              <th>Статус</th>
            </tr>
          </thead>
          <tbody>
            {list.data.data.map((d) => (
              <tr key={d.id}>
                <td>
                  <a href={`#/drafts/${d.id}`}>{d.id.slice(0, 8)}</a>
                </td>
                <td>{d.revision}</td>
                <td>{statusNames[d.status] ?? d.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

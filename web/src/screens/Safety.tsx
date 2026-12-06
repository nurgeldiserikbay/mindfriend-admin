import { useState, type FormEvent } from 'react';
import { hasRole, useApp } from '../context';
import { useLoad } from '../useLoad';
import { useWrite } from '../useWrite';
import { ErrorText, fmt, Loading, Panel } from './common';

interface Entry {
  country: string;
  id: string;
  kind: string;
  locale: string;
  label: string;
  contact: string | null;
  hours: string | null;
  sourceUrl: string;
  verifiedAt: string | null;
  expiresAt: string | null;
  reviewStatus: string;
}

interface Directory {
  latestRevision: number | null;
  live: {
    revision: number;
    contentHash: string;
    publishedAt: string;
    entries: Entry[];
  } | null;
  open: {
    revision: number;
    hash: string;
    status: string;
    entries: Entry[];
    authorId: string;
    requiredReviews: { kind: string; locale?: string }[];
    reviews: {
      kind: string;
      locale?: string;
      decision: string;
      reviewerId: string;
    }[];
  } | null;
}

const reviewNames: Record<string, string> = {
  pending: 'Не проверено',
  approved: 'Проверено',
  retired: 'Выведено',
};
const statusNames: Record<string, string> = {
  draft: 'Черновик',
  submitted: 'Отправлено на проверку',
  in_review: 'На проверке',
  approved: 'Одобрено',
  rejected: 'Отклонено',
};

function Entries({ entries }: { entries: Entry[] }) {
  if (entries.length === 0) return <p>Записей нет.</p>;
  return (
    <table>
      <thead>
        <tr>
          <th>Страна</th>
          <th>Язык</th>
          <th>Название</th>
          <th>Контакт</th>
          <th>Проверено / до</th>
          <th>Статус</th>
        </tr>
      </thead>
      <tbody>
        {entries.map((e) => (
          <tr key={`${e.country}/${e.id}/${e.locale}`}>
            <td>{e.country}</td>
            <td>{e.locale}</td>
            <td>{e.label}</td>
            <td>{e.contact ?? '—'}</td>
            <td>
              {e.verifiedAt ?? '—'} / {e.expiresAt ?? '—'}
            </td>
            <td>{reviewNames[e.reviewStatus] ?? e.reviewStatus}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * A10: offline crisis and support resources (doc 55). Every contact is
 * entered and verified by people against the primary source; nothing here
 * suggests numbers. Saving makes a new revision that needs new reviews.
 */
export function Safety() {
  const { api, session } = useApp();
  const dir = useLoad('/safety/directory', () =>
    api.request<{ data: Directory }>('/safety/directory'),
  );
  const d = dir.data?.data;
  return (
    <>
      <h1>Справочник ресурсов безопасности</h1>
      <p className="hint">
        Каждый номер вносится и проверяется по первоисточнику. Не дополняйте
        записи по памяти. Для публикации нужна клиническая проверка и проверка
        каждого языка.
      </p>
      <ErrorText text={dir.error} />
      <Loading what={dir.data} />
      {d && (
        <>
          <Panel title="Опубликовано">
            {d.live ? (
              <>
                <p>
                  Ревизия {d.live.revision}, опубликована{' '}
                  {fmt(d.live.publishedAt)}.
                </p>
                <Entries entries={d.live.entries} />
              </>
            ) : (
              <p>Справочник ещё не публиковался.</p>
            )}
          </Panel>
          {d.open && <OpenRevision open={d.open} onChange={dir.reload} />}
          {hasRole(session, 'editor') && (
            <Editor
              key={d.latestRevision ?? 0}
              base={d.latestRevision}
              initial={(d.open ?? d.live)?.entries ?? []}
              onSaved={dir.reload}
            />
          )}
        </>
      )}
    </>
  );
}

function OpenRevision({
  open,
  onChange,
}: {
  open: NonNullable<Directory['open']>;
  onChange: () => void;
}) {
  const { session } = useApp();
  const { write, busy, error, reset } = useWrite();
  const [kind, setKind] = useState('clinical');
  const [decision, setDecision] = useState('approve');
  const [reason, setReason] = useState('');
  const act = async (path: string, body: object) => {
    if (
      await write(`/safety/directory/${open.revision}${path}`, {
        body: { hash: open.hash, ...body },
      })
    ) {
      setReason('');
      onChange();
    }
  };
  const reviewing =
    hasRole(session, 'reviewer') &&
    (open.status === 'submitted' || open.status === 'in_review');
  const [k, locale] = kind.split(':');
  return (
    <Panel title={`Ревизия ${open.revision}`}>
      <p>Статус: {statusNames[open.status] ?? open.status}</p>
      <Entries entries={open.entries} />
      <p>
        Нужные проверки:{' '}
        {open.requiredReviews
          .map((r) => {
            const got = open.reviews.find(
              (x) => x.kind === r.kind && x.locale === r.locale,
            );
            const name =
              r.kind === 'clinical' ? 'клиническая' : `язык ${r.locale}`;
            return `${name} (${got ? (got.decision === 'approve' ? 'одобрено' : 'отклонено') : 'ждёт'})`;
          })
          .join(', ')}
      </p>
      {hasRole(session, 'editor') && open.status === 'draft' && (
        <button
          type="button"
          disabled={busy}
          onClick={() => act('/submit', {})}
        >
          Отправить на проверку
        </button>
      )}
      {reviewing && (
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void act('/reviews', {
              kind: k,
              ...(locale ? { locale } : {}),
              decision,
              reason: reason.trim(),
            });
          }}
        >
          <label>
            Вид проверки
            <select
              value={kind}
              onChange={(e) => {
                reset();
                setKind(e.target.value);
              }}
            >
              {open.requiredReviews.map((r) => {
                const v = r.locale ? `locale:${r.locale}` : r.kind;
                return (
                  <option key={v} value={v}>
                    {r.kind === 'clinical' ? 'Клиническая' : `Язык ${r.locale}`}
                  </option>
                );
              })}
            </select>
          </label>
          <label>
            Решение
            <select
              value={decision}
              onChange={(e) => {
                reset();
                setDecision(e.target.value);
              }}
            >
              <option value="approve">Одобрить</option>
              <option value="reject">Отклонить</option>
            </select>
          </label>
          <label>
            Комментарий
            <input
              required
              maxLength={2000}
              value={reason}
              onChange={(e) => {
                reset();
                setReason(e.target.value);
              }}
            />
          </label>
          <button type="submit" disabled={busy}>
            Отправить рецензию
          </button>
        </form>
      )}
      {hasRole(session, 'publisher') && open.status === 'approved' && (
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void act('/publish', { reason: reason.trim() });
          }}
        >
          <label>
            Причина публикации
            <input
              required
              maxLength={2000}
              value={reason}
              onChange={(e) => {
                reset();
                setReason(e.target.value);
              }}
            />
          </label>
          <button type="submit" disabled={busy}>
            Опубликовать справочник
          </button>
        </form>
      )}
      <ErrorText text={error} />
    </Panel>
  );
}

function Editor({
  base,
  initial,
  onSaved,
}: {
  base: number | null;
  initial: Entry[];
  onSaved: () => void;
}) {
  const [text, setText] = useState(() => JSON.stringify(initial, null, 2));
  const [local, setLocal] = useState<string | null>(null);
  const { write, busy, error, reset } = useWrite();
  async function submit(e: FormEvent) {
    e.preventDefault();
    let entries: unknown;
    try {
      entries = JSON.parse(text);
    } catch {
      setLocal('Это не JSON. Проверьте скобки и кавычки.');
      return;
    }
    setLocal(null);
    if (
      await write('/safety/directory', {
        method: 'PUT',
        body: { baseRevision: base, entries },
      })
    ) {
      onSaved();
    }
  }
  return (
    <Panel title="Редактирование">
      <p className="hint">
        Поля записи: country, id, kind (emergency, helpline, text, web,
        guidance), locale, label, contact, hours, sourceUrl (https), verifiedAt,
        expiresAt (не позже 6 месяцев), reviewStatus (pending, approved,
        retired).
      </p>
      <form onSubmit={submit}>
        <label>
          Записи (JSON)
          <textarea
            rows={16}
            value={text}
            onChange={(e) => {
              reset();
              setText(e.target.value);
            }}
          />
        </label>
        <button type="submit" disabled={busy}>
          Сохранить новую ревизию
        </button>
        <ErrorText text={local ?? error} />
      </form>
    </Panel>
  );
}

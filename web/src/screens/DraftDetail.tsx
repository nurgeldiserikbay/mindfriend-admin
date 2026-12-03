import { useState, type FormEvent } from 'react';
import { hasRole, useApp } from '../context';
import { statusNames } from '../messages';
import { useLoad } from '../useLoad';
import { useWrite } from '../useWrite';
import { type CardBody, DraftEditor, stageNames } from './DraftEditor';
import { ErrorText, fmt, Loading, Panel } from './common';

interface Draft {
  id: string;
  revision: number;
  hash: string;
  status: string;
  programId: string;
  locale: 'ru' | 'kk' | 'en';
  title: string;
  cards: CardBody[];
  authorId: string;
  reviews: {
    kind: string;
    decision: string;
    reviewerId: string;
    expiresAt: string;
  }[];
}

const kinds: Record<string, string> = {
  clinical: 'Клиническая',
  license: 'Лицензионная',
  locale: 'Языковая',
};

/** A07/A08/A09: draft review screen with the actions the role allows. */
export function DraftDetail({ id }: { id: string }) {
  const { api, session } = useApp();
  const draft = useLoad(`/drafts/${id}`, () =>
    api.request<{ data: Draft }>(`/drafts/${id}`),
  );
  const [editing, setEditing] = useState(false);
  const d = draft.data?.data;
  const own = d?.authorId === session.adminId;
  return (
    <>
      <h1>Черновик</h1>
      <p>
        <a href="#/drafts">← К списку</a>
      </p>
      <ErrorText text={draft.error} />
      <Loading what={draft.data} />
      {d && (
        <>
          <Panel title={d.title}>
            <dl>
              <dt>Программа</dt>
              <dd>{d.programId}</dd>
              <dt>Язык</dt>
              <dd>{d.locale}</dd>
              <dt>Статус</dt>
              <dd>{statusNames[d.status] ?? d.status}</dd>
              <dt>Ревизия</dt>
              <dd>
                {d.revision} · <code>{d.hash.slice(0, 12)}</code>
              </dd>
              <dt>Карточки</dt>
              <dd>{d.cards.length || '—'}</dd>
            </dl>
          </Panel>
          {d.cards.length > 0 && (
            <Panel title="Тексты карточек">
              {d.cards.map((c) => (
                <article key={c.id} className="card-body" aria-label={c.id}>
                  <h3>
                    {c.number}. {c.title} <code>{c.id}</code>
                  </h3>
                  <p className="instruction">{c.instruction}</p>
                  <p className="hint">
                    {stageNames[c.stage]} · {c.methodId} · {c.durationMin}–
                    {c.durationMax} мин · итог: {c.completionArtifact}
                    {c.sourceIds.length > 0 &&
                      ` · источники: ${c.sourceIds.join(', ')}`}
                  </p>
                </article>
              ))}
            </Panel>
          )}
          <Panel title="Рецензии текущей ревизии">
            {d.reviews.length === 0 ? (
              <p>Рецензий нет.</p>
            ) : (
              <ul>
                {d.reviews.map((r, i) => (
                  <li key={i}>
                    {kinds[r.kind] ?? r.kind}:{' '}
                    {r.decision === 'approve' ? 'одобрено' : 'отклонено'} · до{' '}
                    {fmt(r.expiresAt)}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          {hasRole(session, 'editor') &&
            ['draft', 'rejected'].includes(d.status) && (
              <Panel title="Редактирование">
                {editing ? (
                  <DraftEditor
                    draftId={d.id}
                    hash={d.hash}
                    initial={d}
                    onSaved={() => {
                      setEditing(false);
                      draft.reload();
                    }}
                  />
                ) : (
                  <button type="button" onClick={() => setEditing(true)}>
                    Изменить
                  </button>
                )}
              </Panel>
            )}
          {hasRole(session, 'editor') && d.status === 'draft' && (
            <Transition
              draft={d}
              path="submit"
              title="Отправить на рецензию"
              label="Отправить"
              onDone={draft.reload}
            />
          )}
          {hasRole(session, 'reviewer') &&
            !own &&
            ['submitted', 'in_review'].includes(d.status) && (
              <ReviewForm draft={d} onDone={draft.reload} />
            )}
          {hasRole(session, 'publisher') && d.status === 'approved' && (
            <Transition
              draft={d}
              path="publish"
              title="Публикация"
              label="Опубликовать"
              note="Потребуется подтверждение ключом. Публикатор не может быть автором или рецензентом."
              onDone={draft.reload}
            />
          )}
          {hasRole(session, 'publisher', 'security_admin') &&
            d.status === 'published' && (
              <Transition
                draft={d}
                path="retire"
                title="Снять с публикации"
                label="Снять"
                onDone={draft.reload}
              />
            )}
          {hasRole(session, 'publisher', 'security_admin') &&
            ['approved', 'published', 'retired'].includes(d.status) && (
              <Transition
                draft={d}
                path="revoke"
                title="Экстренный отзыв"
                label="Отозвать"
                danger
                note="Отзыв необратим: контент перестанет показываться у всех пользователей."
                onDone={draft.reload}
              />
            )}
        </>
      )}
    </>
  );
}

function Transition({
  draft,
  path,
  title,
  label,
  note,
  danger,
  onDone,
}: {
  draft: Draft;
  path: 'submit' | 'publish' | 'retire' | 'revoke';
  title: string;
  label: string;
  note?: string;
  danger?: boolean;
  onDone: () => void;
}) {
  const [reason, setReason] = useState('');
  const [confirmed, setConfirmed] = useState(!danger);
  const { write, busy, error, reset } = useWrite();
  async function submit(e: FormEvent) {
    e.preventDefault();
    const out = await write(`/drafts/${draft.id}/${path}`, {
      body: {
        revision: draft.revision,
        hash: draft.hash,
        reason: reason.trim(),
      },
    });
    if (out) onDone();
  }
  return (
    <Panel title={title}>
      <form onSubmit={submit}>
        {note && <p className="hint">{note}</p>}
        <label>
          Причина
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
        {danger && (
          <label className="check">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
            />
            Я понимаю, что это действие нельзя отменить
          </label>
        )}
        <button
          type="submit"
          className={danger ? 'danger' : undefined}
          disabled={busy || !confirmed}
        >
          {label}
        </button>
        <ErrorText text={error} />
      </form>
    </Panel>
  );
}

function ReviewForm({ draft, onDone }: { draft: Draft; onDone: () => void }) {
  const [kind, setKind] = useState('clinical');
  const [decision, setDecision] = useState('approve');
  const [reason, setReason] = useState('');
  const { write, busy, error, reset } = useWrite();
  async function submit(e: FormEvent) {
    e.preventDefault();
    const out = await write(`/drafts/${draft.id}/reviews`, {
      body: {
        revision: draft.revision,
        hash: draft.hash,
        kind,
        decision,
        reason: reason.trim(),
      },
    });
    if (out) onDone();
  }
  return (
    <Panel title="Рецензия">
      <form onSubmit={submit} onChange={reset}>
        <label>
          Вид
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            {Object.entries(kinds).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label>
          Решение
          <select
            value={decision}
            onChange={(e) => setDecision(e.target.value)}
          >
            <option value="approve">Одобрить</option>
            <option value="reject">Отклонить</option>
          </select>
        </label>
        <label>
          Комментарий
          <textarea
            rows={3}
            maxLength={2000}
            required={decision === 'reject'}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </label>
        <button type="submit" disabled={busy}>
          Отправить рецензию
        </button>
        <ErrorText text={error} />
      </form>
    </Panel>
  );
}

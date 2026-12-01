import { useState, type FormEvent } from 'react';
import { useApp } from '../context';
import { roleNames } from '../messages';
import { useLoad } from '../useLoad';
import { useWrite } from '../useWrite';
import { ErrorText, Loading, Panel } from './common';

interface AdminRow {
  id: string;
  email: string;
  roles: string[];
  activeFactors: number;
  suspended: boolean;
}

/**
 * A11: accounts, roles, key enrollment, qualifications. Every change is a
 * proposal approved by a second security admin (doc 31); the server refuses
 * self-targeted and last-admin changes, the UI only explains them.
 */
export function Admins() {
  const { api, session } = useApp();
  const list = useLoad('/admins', () =>
    api.request<{ data: AdminRow[] }>('/admins'),
  );
  const [selected, setSelected] = useState<string | null>(null);
  const target = list.data?.data.find((a) => a.id === selected) ?? null;
  return (
    <>
      <h1>Администраторы</h1>
      <ErrorText text={list.error} />
      <Loading what={list.data} />
      {list.data && (
        <table>
          <thead>
            <tr>
              <th>E-mail</th>
              <th>Роли</th>
              <th>Ключи</th>
              <th>Состояние</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.data.data.map((a) => (
              <tr key={a.id} aria-selected={a.id === selected}>
                <td>{a.email}</td>
                <td>
                  {a.roles.map((r) => roleNames[r] ?? r).join(', ') || '—'}
                </td>
                <td>{a.activeFactors}</td>
                <td>{a.suspended ? 'Приостановлен' : 'Активен'}</td>
                <td>
                  <button
                    type="button"
                    className="link"
                    onClick={() => setSelected(a.id)}
                  >
                    Выбрать
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <CreateAdmin onDone={list.reload} />
      <ApproveProposal />
      {target && target.id === session.adminId && (
        <p className="hint">Изменять собственную учётную запись нельзя.</p>
      )}
      {target && target.id !== session.adminId && (
        <>
          <h2 className="target">{target.email}</h2>
          <RoleProposal target={target} />
          <Enrollment target={target} />
          <QualificationForm target={target} onDone={list.reload} />
          <Suspend target={target} onDone={list.reload} />
        </>
      )}
    </>
  );
}

function CreateAdmin({ onDone }: { onDone: () => void }) {
  const [email, setEmail] = useState('');
  const { write, busy, error, reset } = useWrite();
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (await write('/admins', { body: { email: email.trim() } })) {
      setEmail('');
      onDone();
    }
  }
  return (
    <Panel title="Новая учётная запись">
      <form onSubmit={submit}>
        <label>
          Рабочий e-mail
          <input
            type="email"
            required
            value={email}
            onChange={(e) => {
              reset();
              setEmail(e.target.value);
            }}
          />
        </label>
        <button type="submit" disabled={busy}>
          Создать
        </button>
        <ErrorText text={error} />
      </form>
    </Panel>
  );
}

function RoleProposal({ target }: { target: AdminRow }) {
  const [role, setRole] = useState('editor');
  const [action, setAction] = useState('grant');
  const [reason, setReason] = useState('');
  const [proposal, setProposal] = useState<string | null>(null);
  const { write, busy, error, reset } = useWrite();
  async function submit(e: FormEvent) {
    e.preventDefault();
    const out = await write<{ data: { id: string } }>(
      `/admins/${target.id}/role-proposals`,
      {
        body: { role, action, reason: reason.trim() },
      },
    );
    if (out) setProposal(out.data.id);
  }
  return (
    <Panel title="Предложить изменение роли">
      <form onSubmit={submit} onChange={reset}>
        <label>
          Роль
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            {Object.entries(roleNames).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label>
          Действие
          <select value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="grant">Выдать</option>
            <option value="revoke">Отозвать</option>
          </select>
        </label>
        <label>
          Причина
          <input
            required
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </label>
        <button type="submit" disabled={busy}>
          Предложить
        </button>
        <ErrorText text={error} />
      </form>
      {proposal && (
        <p className="ok">
          Предложение создано. Передайте второму администратору его номер:{' '}
          <code>{proposal}</code>
        </p>
      )}
    </Panel>
  );
}

function ApproveProposal() {
  const [id, setId] = useState('');
  const [done, setDone] = useState<string | null>(null);
  const { write, busy, error, reset } = useWrite();
  async function submit(e: FormEvent) {
    e.preventDefault();
    const out = await write<{ data: { status: string } }>(
      `/role-proposals/${encodeURIComponent(id.trim())}/approve`,
    );
    if (out)
      setDone(
        out.data.status === 'approved'
          ? 'Роль изменена.'
          : 'Срок предложения истёк.',
      );
  }
  return (
    <Panel title="Одобрить изменение роли">
      <form onSubmit={submit}>
        <label>
          Номер предложения
          <input
            required
            value={id}
            onChange={(e) => {
              reset();
              setDone(null);
              setId(e.target.value);
            }}
          />
        </label>
        <button type="submit" disabled={busy}>
          Одобрить
        </button>
        <ErrorText text={error} />
      </form>
      {done && <p className="ok">{done}</p>}
    </Panel>
  );
}

/** Invitation (first key) or recovery (lost key): propose, then a second admin approves. */
function Enrollment({ target }: { target: AdminRow }) {
  const purpose = target.activeFactors === 0 ? 'invitations' : 'recovery';
  const [proposal, setProposal] = useState<string | null>(null);
  const [approveId, setApproveId] = useState('');
  const [credential, setCredential] = useState<{
    value: string;
    expiresAt: string;
  } | null>(null);
  const propose = useWrite();
  const approve = useWrite();
  return (
    <Panel
      title={
        purpose === 'invitations'
          ? 'Приглашение (первый ключ)'
          : 'Восстановление ключа'
      }
    >
      <button
        type="button"
        disabled={propose.busy}
        onClick={async () => {
          const out = await propose.write<{ data: { proposalId: string } }>(
            `/auth/${purpose}`,
            {
              body: { targetId: target.id },
            },
          );
          if (out) setProposal(out.data.proposalId);
        }}
      >
        Предложить
      </button>
      <ErrorText text={propose.error} />
      {proposal && (
        <p className="ok">
          Предложение создано: <code>{proposal}</code>. Одобрить должен другой
          администратор безопасности.
        </p>
      )}
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          const out = await approve.write<{
            data: { credential: string; expiresAt: string };
          }>(
            `/auth/${purpose}/${encodeURIComponent(approveId.trim())}/approve`,
          );
          if (out)
            setCredential({
              value: out.data.credential,
              expiresAt: out.data.expiresAt,
            });
        }}
      >
        <label>
          Номер предложения для одобрения
          <input
            required
            value={approveId}
            onChange={(e) => {
              approve.reset();
              setApproveId(e.target.value);
            }}
          />
        </label>
        <button type="submit" disabled={approve.busy}>
          Одобрить и выдать код
        </button>
        <ErrorText text={approve.error} />
      </form>
      {credential && (
        <div className="secret" role="status">
          <p>
            Одноразовый код показан один раз. Передайте его владельцу по
            отдельному каналу.
          </p>
          <code>{credential.value}</code>
          <button type="button" onClick={() => setCredential(null)}>
            Скрыть
          </button>
        </div>
      )}
    </Panel>
  );
}

function QualificationForm({
  target,
  onDone,
}: {
  target: AdminRow;
  onDone: () => void;
}) {
  const [kind, setKind] = useState('clinical');
  const [locale, setLocale] = useState('ru');
  const [action, setAction] = useState('grant');
  const [ok, setOk] = useState(false);
  const { write, busy, error, reset } = useWrite();
  async function submit(e: FormEvent) {
    e.preventDefault();
    setOk(false);
    const out = await write(`/admins/${target.id}/qualifications`, {
      body: { kind, action, ...(kind === 'locale' ? { locale } : {}) },
    });
    if (out) {
      setOk(true);
      onDone();
    }
  }
  return (
    <Panel title="Квалификация рецензента">
      <form onSubmit={submit} onChange={reset}>
        <label>
          Вид
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="clinical">Клиническая</option>
            <option value="license">Лицензионная</option>
            <option value="locale">Языковая</option>
          </select>
        </label>
        {kind === 'locale' && (
          <label>
            Язык
            <select value={locale} onChange={(e) => setLocale(e.target.value)}>
              <option value="ru">Русский</option>
              <option value="kk">Қазақша</option>
              <option value="en">English</option>
            </select>
          </label>
        )}
        <label>
          Действие
          <select value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="grant">Выдать</option>
            <option value="revoke">Отозвать</option>
          </select>
        </label>
        <button type="submit" disabled={busy}>
          Применить
        </button>
        <ErrorText text={error} />
        {ok && <p className="ok">Готово.</p>}
      </form>
    </Panel>
  );
}

function Suspend({ target, onDone }: { target: AdminRow; onDone: () => void }) {
  const [confirmed, setConfirmed] = useState(false);
  const { write, busy, error } = useWrite();
  if (target.suspended) return null;
  return (
    <Panel title="Приостановить доступ">
      <p className="hint">Все сессии администратора будут завершены.</p>
      <label className="check">
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
        />
        Подтверждаю приостановку
      </label>
      <button
        type="button"
        className="danger"
        disabled={busy || !confirmed}
        onClick={async () => {
          if (await write(`/admins/${target.id}/suspend`)) onDone();
        }}
      >
        Приостановить
      </button>
      <ErrorText text={error} />
    </Panel>
  );
}

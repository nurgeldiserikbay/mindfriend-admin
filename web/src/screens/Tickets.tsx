import { useState, type FormEvent } from 'react';
import { useApp } from '../context';
import { useLoad } from '../useLoad';
import { useWrite } from '../useWrite';
import { ErrorText, Loading, Panel } from './common';

interface Ticket {
  id: string;
  status: string;
  subject: string;
}

/** A13: only tickets assigned to this agent; no user journals or progress. */
export function Tickets() {
  const { api } = useApp();
  const list = useLoad('/tickets', () =>
    api.request<{ data: Ticket[] }>('/tickets'),
  );
  return (
    <>
      <h1>Обращения</h1>
      <p className="hint">
        Здесь видны только назначенные вам обращения. Дневник и прогресс
        пользователя недоступны.
      </p>
      <ErrorText text={list.error} />
      <Loading what={list.data} />
      {list.data && list.data.data.length === 0 && (
        <p>Назначенных обращений нет.</p>
      )}
      {list.data?.data.map((t) => (
        <TicketItem key={t.id} ticket={t} />
      ))}
    </>
  );
}

function TicketItem({ ticket }: { ticket: Ticket }) {
  const [message, setMessage] = useState('');
  const [sent, setSent] = useState(false);
  const { write, busy, error, reset } = useWrite();
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (
      await write(`/tickets/${ticket.id}/replies`, {
        body: { message: message.trim() },
      })
    ) {
      setMessage('');
      setSent(true);
    }
  }
  return (
    <Panel title={ticket.subject}>
      <p>{ticket.status === 'open' ? 'Открыто' : 'Закрыто'}</p>
      {ticket.status === 'open' && (
        <form onSubmit={submit}>
          <label>
            Ответ
            <textarea
              rows={3}
              required
              maxLength={2000}
              value={message}
              onChange={(e) => {
                reset();
                setSent(false);
                setMessage(e.target.value);
              }}
            />
          </label>
          <button type="submit" disabled={busy}>
            Отправить ответ
          </button>
          <ErrorText text={error} />
          {sent && <p className="ok">Ответ отправлен.</p>}
        </form>
      )}
    </Panel>
  );
}

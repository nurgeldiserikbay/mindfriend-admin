import { useApp } from '../context';
import { roleNames } from '../messages';
import { useLoad } from '../useLoad';
import { ErrorText, Panel } from './common';

/** A02/A14: who is signed in and aggregate service health only. */
export function Dashboard() {
  const { api, session } = useApp();
  const health = useLoad('/health', () =>
    api.request<{ data: { status: string } }>('/health'),
  );
  return (
    <>
      <h1>Обзор</h1>
      <Panel title="Сессия">
        <p>{session.email}</p>
        <p>
          Роли:{' '}
          {session.roles.map((r) => roleNames[r] ?? r).join(', ') || 'нет'}
        </p>
      </Panel>
      <Panel title="Состояние сервиса">
        <ErrorText text={health.error} />
        {health.data && (
          <p className={health.data.data.status === 'ok' ? 'ok' : 'error'}>
            {health.data.data.status === 'ok' ? 'Работает' : 'Недоступен'}
          </p>
        )}
      </Panel>
    </>
  );
}

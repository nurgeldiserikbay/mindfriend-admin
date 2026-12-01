import { useState, type FormEvent } from 'react';
import { useWrite } from '../useWrite';
import { ErrorText } from './common';

export interface DraftFields {
  programId: string;
  locale: 'ru' | 'kk' | 'en';
  title: string;
  cardIds: string[];
}

/** A04: create a draft, or edit one with If-Match on its content hash. */
export function DraftEditor({
  initial,
  draftId,
  hash,
  onSaved,
}: {
  initial?: DraftFields;
  draftId?: string;
  hash?: string;
  onSaved: (id: string) => void;
}) {
  const [f, setF] = useState<DraftFields>(
    initial ?? { programId: '', locale: 'ru', title: '', cardIds: [] },
  );
  const [cards, setCards] = useState((initial?.cardIds ?? []).join(', '));
  const { write, busy, error, reset } = useWrite();

  const change = (patch: Partial<DraftFields>) => {
    reset();
    setF((x) => ({ ...x, ...patch }));
  };

  async function submit(e: FormEvent) {
    e.preventDefault();
    // Only the four content fields: the server's schema is strict.
    const body: DraftFields = {
      locale: f.locale,
      title: f.title,
      programId: f.programId.trim().toUpperCase(),
      cardIds: cards
        .split(/[\s,]+/)
        .map((c) => c.trim().toUpperCase())
        .filter(Boolean),
    };
    const out = draftId
      ? await write<{ data: { id: string } }>(`/drafts/${draftId}`, {
          method: 'PATCH',
          body,
          ifMatch: hash,
        })
      : await write<{ data: { id: string } }>('/drafts', { body });
    if (out) onSaved(out.data.id);
  }

  return (
    <form onSubmit={submit} className="editor">
      <label>
        Программа
        <input
          required
          pattern="[A-Za-z0-9_\-]{1,32}"
          disabled={!!draftId}
          value={f.programId}
          onChange={(e) => change({ programId: e.target.value })}
        />
      </label>
      <label>
        Язык
        <select
          disabled={!!draftId}
          value={f.locale}
          onChange={(e) =>
            change({ locale: e.target.value as DraftFields['locale'] })
          }
        >
          <option value="ru">Русский</option>
          <option value="kk">Қазақша</option>
          <option value="en">English</option>
        </select>
      </label>
      <label>
        Название
        <input
          required
          maxLength={200}
          value={f.title}
          onChange={(e) => change({ title: e.target.value })}
        />
      </label>
      <label>
        Карточки (через запятую)
        <textarea
          rows={3}
          value={cards}
          onChange={(e) => {
            reset();
            setCards(e.target.value);
          }}
        />
      </label>
      <button type="submit" disabled={busy}>
        {draftId ? 'Сохранить изменения' : 'Создать черновик'}
      </button>
      <ErrorText text={error} />
    </form>
  );
}

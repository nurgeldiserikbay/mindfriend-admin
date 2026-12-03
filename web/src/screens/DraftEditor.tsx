import { useState, type FormEvent } from 'react';
import { useWrite } from '../useWrite';
import { ErrorText } from './common';

export type Stage = 'selection' | 'practice' | 'consolidation' | 'maintenance';

/** C56: same fields as the bundled app catalog (doc 22, doc 29 Card bodies). */
export interface CardBody {
  id: string;
  number: number;
  stage: Stage;
  methodId: string;
  title: string;
  instruction: string;
  completionArtifact: string;
  durationMin: number;
  durationMax: number;
  sourceIds: string[];
}

export interface DraftFields {
  programId: string;
  locale: 'ru' | 'kk' | 'en';
  title: string;
  cards: CardBody[];
}

export const stageNames: Record<Stage, string> = {
  selection: 'Выбор',
  practice: 'Практика',
  consolidation: 'Закрепление',
  maintenance: 'Поддержание',
};

/** Card fields as typed; numbers and lists are parsed on save. */
interface CardForm {
  id: string;
  number: string;
  stage: Stage;
  methodId: string;
  title: string;
  instruction: string;
  completionArtifact: string;
  durationMin: string;
  durationMax: string;
  sourceIds: string;
}

const toForm = (c: CardBody): CardForm => ({
  ...c,
  number: String(c.number),
  durationMin: String(c.durationMin),
  durationMax: String(c.durationMax),
  sourceIds: c.sourceIds.join(', '),
});

const blank = (n: number): CardForm => ({
  id: '',
  number: String(n),
  stage: 'selection',
  methodId: '',
  title: '',
  instruction: '',
  completionArtifact: '',
  durationMin: '2',
  durationMax: '10',
  sourceIds: '',
});

const fromForm = (c: CardForm): CardBody => ({
  id: c.id.trim().toUpperCase(),
  number: Number(c.number),
  stage: c.stage,
  methodId: c.methodId.trim().toUpperCase(),
  title: c.title.trim(),
  instruction: c.instruction.trim(),
  completionArtifact: c.completionArtifact.trim(),
  durationMin: Number(c.durationMin),
  durationMax: Number(c.durationMax),
  sourceIds: c.sourceIds
    .split(/[\s,]+/)
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean),
});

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
  const [f, setF] = useState({
    programId: initial?.programId ?? '',
    locale: initial?.locale ?? ('ru' as DraftFields['locale']),
    title: initial?.title ?? '',
  });
  const [cards, setCards] = useState<CardForm[]>(
    (initial?.cards ?? []).map(toForm),
  );
  const { write, busy, error, reset } = useWrite();

  const change = (patch: Partial<typeof f>) => {
    reset();
    setF((x) => ({ ...x, ...patch }));
  };
  const changeCard = (i: number, patch: Partial<CardForm>) => {
    reset();
    setCards((cs) => cs.map((c, j) => (j === i ? { ...c, ...patch } : c)));
  };

  async function submit(e: FormEvent) {
    e.preventDefault();
    // Only the content fields: the server's schema is strict.
    const body: DraftFields = {
      locale: f.locale,
      title: f.title,
      programId: f.programId.trim().toUpperCase(),
      cards: cards.map(fromForm),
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
      {cards.map((c, i) => (
        <fieldset key={i} aria-label={`Карточка ${i + 1}`}>
          <legend>Карточка {i + 1}</legend>
          <label>
            Код
            <input
              required
              pattern="[A-Za-z0-9_\-]{1,32}"
              value={c.id}
              onChange={(e) => changeCard(i, { id: e.target.value })}
            />
          </label>
          <label>
            Номер
            <input
              required
              type="number"
              min={1}
              max={100}
              value={c.number}
              onChange={(e) => changeCard(i, { number: e.target.value })}
            />
          </label>
          <label>
            Этап
            <select
              value={c.stage}
              onChange={(e) =>
                changeCard(i, { stage: e.target.value as Stage })
              }
            >
              {Object.entries(stageNames).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </label>
          <label>
            Метод
            <input
              required
              pattern="[Mm][0-9]{2}"
              value={c.methodId}
              onChange={(e) => changeCard(i, { methodId: e.target.value })}
            />
          </label>
          <label>
            Заголовок карточки
            <input
              required
              maxLength={200}
              value={c.title}
              onChange={(e) => changeCard(i, { title: e.target.value })}
            />
          </label>
          <label>
            Инструкция
            <textarea
              required
              rows={3}
              maxLength={2000}
              value={c.instruction}
              onChange={(e) => changeCard(i, { instruction: e.target.value })}
            />
          </label>
          <label>
            Итог выполнения
            <input
              required
              maxLength={200}
              value={c.completionArtifact}
              onChange={(e) =>
                changeCard(i, { completionArtifact: e.target.value })
              }
            />
          </label>
          <label>
            Минут от
            <input
              required
              type="number"
              min={1}
              max={120}
              value={c.durationMin}
              onChange={(e) => changeCard(i, { durationMin: e.target.value })}
            />
          </label>
          <label>
            Минут до
            <input
              required
              type="number"
              min={1}
              max={120}
              value={c.durationMax}
              onChange={(e) => changeCard(i, { durationMax: e.target.value })}
            />
          </label>
          <label>
            Источники (через запятую)
            <input
              value={c.sourceIds}
              onChange={(e) => changeCard(i, { sourceIds: e.target.value })}
            />
          </label>
          <button
            type="button"
            className="link"
            onClick={() => {
              reset();
              setCards((cs) => cs.filter((_, j) => j !== i));
            }}
          >
            Убрать карточку
          </button>
        </fieldset>
      ))}
      <button
        type="button"
        onClick={() => {
          reset();
          setCards((cs) => [...cs, blank(cs.length + 1)]);
        }}
      >
        Добавить карточку
      </button>
      <button type="submit" disabled={busy}>
        {draftId ? 'Сохранить изменения' : 'Создать черновик'}
      </button>
      <ErrorText text={error} />
    </form>
  );
}

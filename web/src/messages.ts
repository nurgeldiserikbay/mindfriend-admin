import { ApiError } from './api';

const byCode: Record<string, string> = {
  invalid_or_expired: 'Вход не выполнен. Проверьте e-mail и ключ.',
  unauthenticated: 'Сессия завершена. Войдите снова.',
  forbidden: 'Недостаточно прав для этого действия.',
  csrf_failed: 'Запрос отклонён. Обновите страницу и войдите снова.',
  step_up_required: 'Подтвердите действие ключом безопасности.',
  throttled: 'Слишком много попыток. Подождите и повторите.',
  invalid_input: 'Проверьте заполнение полей.',
  bad_request: 'Запрос не принят.',
  payload_too_large: 'Слишком большой объём данных.',
  unavailable: 'Сервис временно недоступен.',
  not_found: 'Не найдено.',
  stale_revision: 'Черновик изменился. Откройте его заново и повторите.',
  immutable: 'Этот черновик больше нельзя менять.',
  identity_change: 'Программу и язык черновика менять нельзя.',
  invalid_transition: 'Это действие недоступно в текущем статусе.',
  incomplete: 'Черновик не заполнен до конца.',
  already_reviewed: 'Вы уже оставили рецензию этого вида.',
  revoked: 'Черновик отозван.',
  not_approved: 'Не хватает действующих одобрений рецензентов.',
  approval_expired: 'Срок одобрения истёк. Нужна новая рецензия.',
  self_review: 'Нельзя рецензировать собственный черновик.',
  not_qualified: 'У вас нет нужной квалификации рецензента.',
  not_independent: 'Публикатор не может быть автором или рецензентом.',
  self_escalation: 'Нельзя менять собственные роли.',
  self_approval: 'Нужен второй, независимый администратор.',
  self_target: 'Нельзя выполнить это действие над своей учётной записью.',
  last_admin: 'Должно оставаться не менее двух администраторов безопасности.',
  last_factor: 'Нельзя удалить последний ключ.',
  already_enrolled: 'Ключ уже зарегистрирован.',
  proposal_pending: 'Такое предложение уже ожидает одобрения.',
  proposal_closed: 'Предложение уже закрыто.',
  proposal_expired: 'Срок предложения истёк.',
  no_change: 'Изменений нет.',
  exists: 'Такая учётная запись уже существует.',
  resource_expired:
    'Срок проверки ресурсов безопасности истёк. Проверьте и опубликуйте справочник заново.',
  bad_signature: 'Подпись не подходит к активному ключу.',
  superseded: 'Есть более новый выпуск. Подпишите его.',
  key_changed: 'Активный ключ сменился. Перевыпустите каталог.',
  expired: 'Срок выпуска истёк до подписи. Перевыпустите каталог.',
  already_signed: 'Этот выпуск уже подписан другой подписью.',
};

/** User-facing text: never the raw server message or stack. */
export function describe(e: unknown): string {
  if (e instanceof ApiError) {
    return byCode[e.code] ?? `Действие не выполнено (${e.code}).`;
  }
  if (e instanceof DOMException && e.name === 'NotAllowedError') {
    return 'Ключ безопасности не подтвердил действие.';
  }
  return 'Действие не выполнено. Повторите позже.';
}

export const roleNames: Record<string, string> = {
  editor: 'Редактор',
  reviewer: 'Рецензент',
  publisher: 'Публикатор',
  security_admin: 'Администратор безопасности',
  auditor: 'Аудитор',
  support: 'Поддержка',
};

export const statusNames: Record<string, string> = {
  draft: 'Черновик',
  submitted: 'Отправлен',
  in_review: 'На рецензии',
  approved: 'Одобрен',
  rejected: 'Отклонён',
  published: 'Опубликован',
  retired: 'Снят',
  revoked: 'Отозван',
};

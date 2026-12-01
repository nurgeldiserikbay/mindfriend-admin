import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly headers: Record<string, string> = {},
  ) {
    super(message);
  }
}

/** Refused for separation of duties: audited as denied, then returned. */
export class Refusal extends ApiError {}

export const Errors = {
  unauthenticated: () =>
    new ApiError(401, 'unauthenticated', 'Authentication required'),
  invalidOrExpired: () =>
    new ApiError(401, 'invalid_or_expired', 'Invalid or expired credentials'),
  forbidden: () => new ApiError(403, 'forbidden', 'Not permitted'),
  csrf: () => new ApiError(403, 'csrf_failed', 'Request origin not accepted'),
  stepUp: () =>
    new ApiError(403, 'step_up_required', 'Confirm with your security key'),
  notFound: () => new ApiError(404, 'not_found', 'Not found'),
  conflict: (code: string, message: string) => new ApiError(409, code, message),
  invalid: (details: unknown[] = []) => {
    const e = new ApiError(422, 'invalid_input', 'Invalid input');
    (e as ApiError & { details: unknown[] }).details = details;
    return e;
  },
  missingIdempotencyKey: () =>
    new ApiError(
      400,
      'idempotency_key_required',
      'Idempotency-Key header is required',
    ),
  throttled: (retryAfter: number) =>
    new ApiError(429, 'throttled', 'Too many requests', {
      'Retry-After': String(Math.max(1, retryAfter)),
    }),
  unavailable: () =>
    new ApiError(503, 'unavailable', 'Temporarily unavailable'),
};

/** Admin error envelope: `{code, message, requestId}`; never echoes input. */
@Catch()
export class ErrorFilter implements ExceptionFilter {
  catch(exception: unknown, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const res = ctx.getResponse<Response>();
    ctx.getRequest<Request>();
    let err: ApiError;
    if (exception instanceof ApiError) {
      err = exception;
    } else if (exception instanceof HttpException) {
      const status = exception.getStatus();
      err =
        status === 404
          ? Errors.notFound()
          : new ApiError(status, 'bad_request', 'Bad request');
    } else if (isClientError(exception)) {
      err =
        exception.status === 413
          ? new ApiError(413, 'payload_too_large', 'Request too large')
          : new ApiError(400, 'bad_request', 'Bad request');
    } else {
      err = Errors.unavailable();
    }
    for (const [k, v] of Object.entries(err.headers)) res.setHeader(k, v);
    res.setHeader('Cache-Control', 'no-store');
    const details = (err as ApiError & { details?: unknown[] }).details;
    res.status(err.status).json({
      code: err.code,
      message: err.message,
      requestId: randomUUID(),
      ...(details ? { details } : {}),
    });
  }
}

function isClientError(e: unknown): e is { status: number } {
  const status = (e as { status?: unknown } | null)?.status;
  return typeof status === 'number' && status >= 400 && status < 500;
}

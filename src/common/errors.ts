import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';
import { OwnerInactiveError } from '../db/database';

/** Error codes from doc 27 Errors; messages never echo input. */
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

export const Errors = {
  invalidOrExpired: () =>
    new ApiError(401, 'invalid_or_expired', 'Invalid or expired credentials'),
  unauthenticated: () =>
    new ApiError(401, 'unauthenticated', 'Authentication required'),
  recentAuthRequired: () =>
    new ApiError(403, 'recent_auth_required', 'Sign in again to continue'),
  staleTerms: () =>
    new ApiError(
      409,
      'terms_changed',
      'Terms changed; review and accept again',
    ),
  consentRequired: () =>
    new ApiError(403, 'consent_required', 'Cloud sync consent is required'),
  snapshotReset: () =>
    new ApiError(
      409,
      'snapshot_reset_required',
      'Snapshot expired or no longer valid; start again',
    ),
  snapshotTooLarge: () =>
    new ApiError(422, 'snapshot_too_large', 'Snapshot exceeds the size limit'),
  conflict: (code: string, message: string) => new ApiError(409, code, message),
  notFound: () => new ApiError(404, 'not_found', 'Not found'),
  idempotencyMismatch: () =>
    new ApiError(
      422,
      'idempotency_key_reused',
      'Idempotency-Key was used with a different request',
    ),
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

export function requestId(req: Request): string {
  const existing = (req as Request & { requestId?: string }).requestId;
  if (existing) return existing;
  const id = randomUUID();
  (req as Request & { requestId?: string }).requestId = id;
  return id;
}

/** Error envelope from the OpenAPI draft; no stack, no input echo. */
@Catch()
export class ErrorFilter implements ExceptionFilter {
  catch(exception: unknown, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const req = ctx.getRequest<Request>();
    const res = ctx.getResponse<Response>();
    let err: ApiError;
    if (exception instanceof ApiError) {
      err = exception;
    } else if (exception instanceof OwnerInactiveError) {
      err = Errors.unauthenticated();
    } else if (exception instanceof HttpException) {
      const status = exception.getStatus();
      err =
        status === 404
          ? Errors.notFound()
          : status === 413 || status === 400
            ? new ApiError(400, 'bad_request', 'Bad request')
            : new ApiError(status, 'error', 'Request failed');
    } else if (isClientError(exception)) {
      // body-parser: malformed JSON or body over the limit.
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
      error: {
        code: err.code,
        message: err.message,
        ...(details ? { details } : {}),
      },
      request_id: requestId(req),
    });
  }
}

function isClientError(e: unknown): e is { status: number } {
  const status = (e as { status?: unknown } | null)?.status;
  return typeof status === 'number' && status >= 400 && status < 500;
}

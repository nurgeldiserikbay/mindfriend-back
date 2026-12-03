import {
  Body,
  Controller,
  Headers,
  HttpCode,
  Inject,
  Param,
  Patch,
  Post,
  UseGuards,
} from '@nestjs/common';
import type { PoolClient } from 'pg';
import type { SessionContext } from '../auth/auth.service';
import { Session, SessionGuard } from '../auth/session.guard';
import { uuidFromDigest } from '../common/canonical';
import { ApiError, Errors } from '../common/errors';
import { idempotencyKey, parse, uuid } from '../common/validation';
import { Keys } from '../crypto/keys';
import { Database } from '../db/database';
import { consentState, lockFeed } from '../sync/feed';
import { DATABASE, KEYS } from '../tokens';
import { Outcome, ProgramService } from './program.service';
import {
  EnrollmentChange,
  EnrollmentCreate,
  HoldActivate,
  HoldRelease,
  TaskEvent,
} from './schemas';

/**
 * Direct program routes (OpenAPI: PATCH /enrollments/{id}, POST
 * /tasks/{id}/events, safety-hold activate/release). Same operations and
 * idempotency records as the sync batch.
 */
@Controller('v1')
@UseGuards(SessionGuard)
export class ProgramController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(KEYS) private readonly keys: Keys,
    private readonly program: ProgramService,
  ) {}

  private async run<V>(
    s: SessionContext,
    fn: (c: PoolClient) => Promise<Outcome<V>>,
  ): Promise<{ data: V }> {
    const out = await this.db.asOwner(s.ownerId, async (c) => {
      await lockFeed(c, s.ownerId);
      // Consent is checked before any cached result is returned (SYNC-03).
      if (!(await consentState(c, s.ownerId)).sync) {
        throw Errors.consentRequired();
      }
      return fn(c);
    });
    switch (out.kind) {
      case 'applied':
      case 'duplicate':
        return { data: out.view };
      case 'not_found':
        throw Errors.notFound();
      case 'mismatch':
        throw Errors.idempotencyMismatch();
      case 'invalid':
        throw Errors.invalid([{ path: '', code: out.code }]);
      case 'conflict':
        throw new ApiError(409, out.code, conflictMessage(out.code));
    }
  }

  /** C64: online creation with a client id; same rules as sync kind enrollment. */
  @Post('enrollments')
  @HttpCode(201)
  create(
    @Session() s: SessionContext,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    const req = parse(EnrollmentCreate, body);
    const operationId = uuidFromDigest(
      this.keys.digest(
        'operation',
        'enrollment-create',
        s.ownerId,
        idempotencyKey(key),
      ),
    );
    return this.run(s, (c) =>
      this.program.upsertEnrollment(
        c,
        s.ownerId,
        req.id,
        operationId,
        0,
        req.enrollment,
      ),
    );
  }

  @Patch('enrollments/:id')
  @HttpCode(200)
  change(
    @Session() s: SessionContext,
    @Param('id') id: string,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    const enrollmentId = parse(uuid, id);
    const req = parse(EnrollmentChange, body);
    const operationId = uuidFromDigest(
      this.keys.digest(
        'operation',
        'enrollment-change',
        s.ownerId,
        idempotencyKey(key),
      ),
    );
    return this.run(s, (c) =>
      this.program.changeEnrollment(
        c,
        s.ownerId,
        enrollmentId,
        operationId,
        req,
      ),
    );
  }

  @Post('tasks/:id/events')
  @HttpCode(200)
  event(
    @Session() s: SessionContext,
    @Param('id') id: string,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    idempotencyKey(key);
    const taskId = parse(uuid, id);
    const req = parse(TaskEvent, body);
    return this.run(s, (c) =>
      this.program.taskEvent(c, s.ownerId, taskId, req),
    );
  }

  @Post('enrollments/:id/safety-hold/activate')
  @HttpCode(200)
  activate(
    @Session() s: SessionContext,
    @Param('id') id: string,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    idempotencyKey(key);
    const enrollmentId = parse(uuid, id);
    const req = parse(HoldActivate, body);
    return this.run(s, (c) =>
      this.program.activateHold(c, s.ownerId, enrollmentId, req.operationId),
    );
  }

  @Post('enrollments/:id/safety-hold/release')
  @HttpCode(200)
  release(
    @Session() s: SessionContext,
    @Param('id') id: string,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    idempotencyKey(key);
    const enrollmentId = parse(uuid, id);
    const req = parse(HoldRelease, body);
    return this.run(s, (c) =>
      this.program.releaseHold(c, s.ownerId, enrollmentId, req),
    );
  }
}

function conflictMessage(code: string): string {
  switch (code) {
    case 'stale_revision':
      return 'The resource changed; reload and try again';
    case 'safety_hold_active':
      return 'Release the safety pause before resuming';
    case 'stale_hold':
      return 'The safety pause changed; review it again';
    case 'hold_not_active':
      return 'No safety pause is active';
    case 'late_confirmation_required':
      return 'Confirm completing a task after its window';
    case 'primary_enrollment_exists':
      return 'Another program is already running; stop it first';
    default:
      return 'This change is not possible in the current state';
  }
}

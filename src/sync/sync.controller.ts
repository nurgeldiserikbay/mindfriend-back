import {
  Body,
  Controller,
  Headers,
  HttpCode,
  Post,
  UseGuards,
} from '@nestjs/common';
import type { SessionContext } from '../auth/auth.service';
import { Session, SessionGuard } from '../auth/session.guard';
import { idempotencyKey } from '../common/validation';
import { SnapshotService } from './snapshot.service';
import { SyncService } from './sync.service';

@Controller('v1')
@UseGuards(SessionGuard)
export class SyncController {
  constructor(
    private readonly sync: SyncService,
    private readonly snapshots: SnapshotService,
  ) {}

  @Post('consents')
  @HttpCode(200)
  async consent(
    @Session() s: SessionContext,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    return { data: await this.sync.consent(s, body, idempotencyKey(key)) };
  }

  /** Per-operation idempotency is by operationId; the header is still required. */
  @Post('sync')
  @HttpCode(200)
  async push(
    @Session() s: SessionContext,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    idempotencyKey(key);
    return { data: await this.sync.sync(s, body) };
  }

  @Post('sync/snapshot')
  @HttpCode(200)
  async snapshot(
    @Session() s: SessionContext,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    idempotencyKey(key);
    return { data: await this.snapshots.page(s, body) };
  }
}

import {
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  Put,
  UseGuards,
} from '@nestjs/common';
import type { SessionContext } from '../auth/auth.service';
import { Session, SessionGuard } from '../auth/session.guard';
import { idempotencyKey } from '../common/validation';
import { JournalService } from './journal.service';

/** ADR-29 routes; wire format follows contracts/openapi.json. */
@Controller('v1')
@UseGuards(SessionGuard)
export class JournalController {
  constructor(private readonly journal: JournalService) {}

  @Get('journal-key')
  async getKey(@Session() s: SessionContext) {
    return { data: await this.journal.getKey(s) };
  }

  @Put('journal-key')
  @HttpCode(200)
  async putKey(
    @Session() s: SessionContext,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    return {
      data: await this.journal.putKey(s, body, idempotencyKey(key)),
    };
  }

  @Delete('journal')
  @HttpCode(200)
  async deleteAll(
    @Session() s: SessionContext,
    @Headers('idempotency-key') key: string,
  ) {
    await this.journal.deleteAll(s, idempotencyKey(key));
    return { data: { ok: true as const } };
  }
}

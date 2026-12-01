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
import { ImportService } from './import.service';

@Controller('v1/me/import')
@UseGuards(SessionGuard)
export class ImportController {
  constructor(private readonly imports: ImportService) {}

  @Post('preview')
  @HttpCode(200)
  async preview(
    @Session() s: SessionContext,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    idempotencyKey(key);
    return { data: await this.imports.preview(s, body) };
  }

  @Post('commit')
  @HttpCode(200)
  async commit(
    @Session() s: SessionContext,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    return { data: await this.imports.commit(s, body, idempotencyKey(key)) };
  }
}

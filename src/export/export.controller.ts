import {
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  Param,
  Post,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import type { SessionContext } from '../auth/auth.service';
import { Session, SessionGuard } from '../auth/session.guard';
import { idempotencyKey, parse, uuid } from '../common/validation';
import { ExportService } from './export.service';

const CHUNK = 64 * 1024;
/** Authorization is rechecked every this many chunks (PF-36). */
const RECHECK_EVERY = 16;

@Controller('v1/me/export')
@UseGuards(SessionGuard)
export class ExportController {
  constructor(private readonly exports: ExportService) {}

  @Post()
  @HttpCode(200)
  async request(
    @Session() s: SessionContext,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    return {
      data: await this.exports.request(s, idempotencyKey(key), body),
    };
  }

  @Get(':id')
  async status(@Session() s: SessionContext, @Param('id') id: string) {
    return { data: await this.exports.status(s, parse(uuid, id)) };
  }

  @Post(':id/download')
  @HttpCode(200)
  async download(
    @Session() s: SessionContext,
    @Param('id') id: string,
    @Headers('idempotency-key') key: string,
    @Res({ passthrough: true }) res: Response,
  ) {
    res.setHeader('Cache-Control', 'no-store');
    return {
      data: await this.exports.issue(s, parse(uuid, id), idempotencyKey(key)),
    };
  }

  @Post(':id/redeem')
  async redeem(
    @Session() s: SessionContext,
    @Param('id') id: string,
    @Body() body: unknown,
    @Res() res: Response,
  ): Promise<void> {
    const { archive, stillAuthorized } = await this.exports.redeem(
      s,
      parse(uuid, id),
      body,
    );
    res.status(200);
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Length', String(archive.length));
    res.setHeader(
      'Content-Disposition',
      'attachment; filename="mindfriend-export.zip"',
    );
    for (let i = 0, n = 0; i < archive.length; i += CHUNK, n++) {
      if (n > 0 && n % RECHECK_EVERY === 0 && !(await stillAuthorized())) {
        // Revoked mid-stream: stop; bytes already sent cannot be recalled.
        res.destroy();
        return;
      }
      if (!res.write(archive.subarray(i, i + CHUNK))) {
        await new Promise<void>((resolve) => res.once('drain', resolve));
      }
    }
    res.end();
  }
}

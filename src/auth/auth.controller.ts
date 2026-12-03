import {
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  Ip,
  Param,
  Post,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import { idempotencyKey, parse, uuid } from '../common/validation';
import { AuthService, SessionContext } from './auth.service';
import { Session, SessionGuard } from './session.guard';

/** Doc 27 endpoints; wire format follows contracts/openapi.json. */
@Controller('v1')
export class AuthController {
  constructor(private readonly auth: AuthService) {}

  @Post('auth/challenges')
  @HttpCode(200)
  async challenge(
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
    @Ip() ip: string,
  ) {
    return { data: await this.auth.challenge(body, idempotencyKey(key), ip) };
  }

  @Post('auth/verify')
  async verify(
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
    @Ip() ip: string,
    @Res({ passthrough: true }) res: Response,
  ) {
    const r = await this.auth.verify(body, idempotencyKey(key), ip);
    res.status(r.status);
    return { data: r.data };
  }

  @Post('auth/enroll')
  @HttpCode(200)
  async enroll(@Body() body: unknown, @Headers('idempotency-key') key: string) {
    return { data: await this.auth.enroll(body, idempotencyKey(key)) };
  }

  @Post('auth/refresh')
  @HttpCode(200)
  async refresh(
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
  ) {
    return { data: await this.auth.refresh(body, idempotencyKey(key)) };
  }

  @Post('auth/logout')
  @HttpCode(200)
  @UseGuards(SessionGuard)
  async logout(
    @Session() s: SessionContext,
    @Headers('idempotency-key') key: string,
  ) {
    idempotencyKey(key);
    await this.auth.logout(s);
    return { data: { ok: true } };
  }

  @Post('auth/step-up/challenge')
  @HttpCode(200)
  @UseGuards(SessionGuard)
  async stepUpChallenge(
    @Session() s: SessionContext,
    @Headers('idempotency-key') key: string,
    @Ip() ip: string,
  ) {
    return {
      data: await this.auth.stepUpChallenge(s, idempotencyKey(key), ip),
    };
  }

  @Post('auth/step-up/verify')
  @HttpCode(200)
  @UseGuards(SessionGuard)
  async stepUpVerify(
    @Session() s: SessionContext,
    @Body() body: unknown,
    @Headers('idempotency-key') key: string,
    @Ip() ip: string,
  ) {
    return {
      data: await this.auth.stepUpVerify(s, body, idempotencyKey(key), ip),
    };
  }

  @Get('me/sessions')
  @UseGuards(SessionGuard)
  async sessions(@Session() s: SessionContext) {
    return { data: await this.auth.sessions(s) };
  }

  @Delete('me/sessions/:id')
  @UseGuards(SessionGuard)
  async revoke(
    @Session() s: SessionContext,
    @Param('id') id: string,
    @Headers('idempotency-key') key: string,
  ) {
    idempotencyKey(key);
    await this.auth.revoke(s, parse(uuid, id));
    return { data: { ok: true } };
  }
}

import {
  CanActivate,
  ExecutionContext,
  Inject,
  Injectable,
  createParamDecorator,
} from '@nestjs/common';
import type { Request } from 'express';
import { verifyAccess } from '../crypto/access-token';
import { Keys } from '../crypto/keys';
import { Errors } from '../common/errors';
import { KEYS } from '../tokens';
import { AuthService, SessionContext } from './auth.service';

type AuthedRequest = Request & { session?: SessionContext };

/**
 * Bearer access token plus a live session check on every request, so a
 * revoked session or device loses access immediately (AUTH-10, AUTH-16).
 */
@Injectable()
export class SessionGuard implements CanActivate {
  constructor(
    @Inject(KEYS) private readonly keys: Keys,
    private readonly auth: AuthService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<AuthedRequest>();
    const header = req.headers.authorization;
    if (!header?.startsWith('Bearer ')) throw Errors.unauthenticated();
    const claims = verifyAccess(
      this.keys.accessKey,
      header.slice(7),
      Math.floor(Date.now() / 1000),
    );
    if (!claims) throw Errors.unauthenticated();
    const owner = await this.auth.check(claims.sid, claims.did);
    if (!owner || owner !== claims.sub) throw Errors.unauthenticated();
    req.session = {
      ownerId: owner,
      sessionId: claims.sid,
      deviceId: claims.did,
    };
    return true;
  }
}

export const Session = createParamDecorator(
  (_: unknown, ctx: ExecutionContext): SessionContext =>
    ctx.switchToHttp().getRequest<AuthedRequest>().session!,
);

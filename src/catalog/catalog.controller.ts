import { Controller, Get, Inject, Query, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { z } from 'zod';
import { Errors } from '../common/errors';
import { parse } from '../common/validation';
import { Database } from '../db/database';
import { DATABASE } from '../tokens';

/**
 * Public, unauthenticated content distribution. The release is served
 * byte-exact as imported; clients verify the signature themselves (SEC07)
 * and must not trust this server for content integrity.
 */
@Controller('v1')
export class CatalogController {
  constructor(@Inject(DATABASE) private readonly db: Database) {}

  @Get('catalog')
  async latest(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const r = (
      await this.db.user.query<{
        sequence: number;
        body: string;
        signature: string;
        key_id: string;
      }>(
        'SELECT sequence, body, signature, key_id FROM public.catalog_release ORDER BY sequence DESC LIMIT 1',
      )
    ).rows[0];
    if (!r) throw Errors.notFound();
    const etag = `"catalog-${r.sequence}"`;
    res.setHeader('ETag', etag);
    res.setHeader('Cache-Control', 'public, max-age=300');
    if (req.headers['if-none-match'] === etag) {
      res.status(304);
      return;
    }
    return { data: { body: r.body, signature: r.signature, keyId: r.key_id } };
  }

  /** OpenAPI `GET /programs`: live programs for a locale. */
  @Get('programs')
  async programs(@Query() q: unknown) {
    const { locale } = parse(
      z.strictObject({ locale: z.enum(['ru', 'kk', 'en']) }),
      q,
    );
    const r = await this.db.user.query<{
      program_id: string;
      version: string;
      locale: string;
      title: string;
    }>(
      `SELECT program_id, version, locale, title FROM public.program_version
        WHERE status = 'approved' AND locale = $1 AND title IS NOT NULL AND expires_at > now()
        ORDER BY program_id`,
      [locale],
    );
    return {
      data: r.rows.map((x) => ({
        id: x.program_id,
        version: x.version,
        locale: x.locale,
        title: x.title,
      })),
    };
  }
}

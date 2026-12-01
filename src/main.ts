import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { json } from 'express';
import { AppModule } from './app.module';
import { loadConfig } from './config';

export function configure(app: NestExpressApplication) {
  app.disable('x-powered-by');
  // Sync batches carry up to 100 changes (journal ciphertext included) and
  // an import preview up to 500 records (doc 38: 1 MiB); everything else is small.
  app.use('/v1/sync', json({ limit: '2mb' }));
  app.use('/v1/me/import/preview', json({ limit: '1mb' }));
  app.useBodyParser('json', { limit: '16kb' });
  app.set('trust proxy', false);
  return app;
}

async function bootstrap() {
  const config = loadConfig();
  // No request logging: bodies carry codes, tokens and e-mail (INF05).
  const app = await NestFactory.create<NestExpressApplication>(
    AppModule.create({ config }),
    { logger: ['error', 'warn'], bodyParser: false },
  );
  configure(app);
  app.enableShutdownHooks();
  await app.listen(config.PORT);
}

if (require.main === module) {
  void bootstrap();
}

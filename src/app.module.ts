import { DynamicModule, Module } from '@nestjs/common';
import { APP_FILTER } from '@nestjs/core';
import { AuthController } from './auth/auth.controller';
import { AuthService } from './auth/auth.service';
import { OTP_MAILER, OtpMailer, OutboxMailer } from './auth/mailer';
import { SessionGuard } from './auth/session.guard';
import { ErrorFilter } from './common/errors';
import { Config } from './config';
import { Keys } from './crypto/keys';
import { Database } from './db/database';
import { HealthController } from './health/health.controller';
import { SyncController } from './sync/sync.controller';
import { SyncService } from './sync/sync.service';
import { SnapshotService } from './sync/snapshot.service';
import { ImportController } from './importer/import.controller';
import { ImportService } from './importer/import.service';
import { CONFIG, DATABASE, KEYS } from './tokens';

export interface AppDeps {
  config: Config;
  database?: Database;
  mailer?: OtpMailer;
}

@Module({})
export class AppModule {
  static create({ config, database, mailer }: AppDeps): DynamicModule {
    return {
      module: AppModule,
      controllers: [
        AuthController,
        HealthController,
        SyncController,
        ImportController,
      ],
      providers: [
        { provide: CONFIG, useValue: config },
        {
          provide: DATABASE,
          useValue:
            database ??
            Database.connect(
              config.DATABASE_URL_AUTH,
              config.DATABASE_URL_USER,
            ),
        },
        {
          provide: KEYS,
          useValue: new Keys(
            config.MF_DIGEST_KEY,
            config.MF_DATA_KEY,
            config.MF_ACCESS_KEY,
          ),
        },
        {
          provide: OTP_MAILER,
          useValue: mailer ?? new OutboxMailer(config.MAIL_OUTBOX_DIR),
        },
        { provide: APP_FILTER, useClass: ErrorFilter },
        AuthService,
        SyncService,
        SnapshotService,
        ImportService,
        SessionGuard,
      ],
    };
  }
}

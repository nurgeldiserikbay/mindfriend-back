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
import { ExportController } from './export/export.controller';
import { ExportService } from './export/export.service';
import { AccountController } from './account/account.controller';
import {
  ArtifactStore,
  FilesystemArtifactStore,
} from './storage/artifact-store';
import { ARTIFACT_STORE, CONFIG, DATABASE, KEYS } from './tokens';

export interface AppDeps {
  config: Config;
  database?: Database;
  mailer?: OtpMailer;
  store?: ArtifactStore;
}

@Module({})
export class AppModule {
  static create({ config, database, mailer, store }: AppDeps): DynamicModule {
    return {
      module: AppModule,
      controllers: [
        AuthController,
        HealthController,
        SyncController,
        ImportController,
        ExportController,
        AccountController,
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
        {
          provide: ARTIFACT_STORE,
          useValue: store ?? new FilesystemArtifactStore(config.ARTIFACT_DIR),
        },
        { provide: APP_FILTER, useClass: ErrorFilter },
        AuthService,
        SyncService,
        SnapshotService,
        ImportService,
        ExportService,
        SessionGuard,
      ],
    };
  }
}

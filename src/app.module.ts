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
import { JournalController } from './sync/journal.controller';
import { JournalService } from './sync/journal.service';
import { SnapshotService } from './sync/snapshot.service';
import { ImportController } from './importer/import.controller';
import { ImportService } from './importer/import.service';
import { ExportController } from './export/export.controller';
import { ExportService } from './export/export.service';
import { AccountController } from './account/account.controller';
import { CatalogController } from './catalog/catalog.controller';
import { ProgramController } from './program/program.controller';
import { ProgramService } from './program/program.service';
import {
  ArtifactStore,
  FilesystemArtifactStore,
} from './storage/artifact-store';
import { DeletionLedger, FileDeletionLedger } from './recovery/ledger';
import {
  ARTIFACT_STORE,
  CONFIG,
  DATABASE,
  DELETION_LEDGER,
  KEYS,
} from './tokens';

export interface AppDeps {
  config: Config;
  database?: Database;
  mailer?: OtpMailer;
  store?: ArtifactStore;
  ledger?: DeletionLedger;
}

@Module({})
export class AppModule {
  static create({
    config,
    database,
    mailer,
    store,
    ledger,
  }: AppDeps): DynamicModule {
    const keys = new Keys(
      config.MF_DIGEST_KEY,
      config.MF_DATA_KEY,
      config.MF_ACCESS_KEY,
    );
    return {
      module: AppModule,
      controllers: [
        AuthController,
        HealthController,
        SyncController,
        JournalController,
        ImportController,
        ExportController,
        AccountController,
        ProgramController,
        CatalogController,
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
        { provide: KEYS, useValue: keys },
        {
          provide: DELETION_LEDGER,
          useValue: ledger ?? new FileDeletionLedger(config.LEDGER_PATH, keys),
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
        JournalService,
        SnapshotService,
        ImportService,
        ExportService,
        ProgramService,
        SessionGuard,
      ],
    };
  }
}

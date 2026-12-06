import { DynamicModule, Module } from '@nestjs/common';
import { APP_FILTER } from '@nestjs/core';
import { AdminsController } from './admins/admins.controller';
import { AuthController } from './auth/auth.controller';
import { ContentController } from './content/content.controller';
import { RolesController } from './roles/roles.controller';
import { OperationsController } from './support/support.controller';
import { EnrollmentController } from './auth/enrollment.controller';
import { SessionService } from './auth/session.service';
import { ErrorFilter } from './common/errors';
import { Config } from './config';
import { Database } from './db/database';
import { ProbeController } from './health/health.controller';
import { CatalogController } from './catalog/catalog.controller';
import { SafetyController } from './safety/safety.controller';
import { keyringFromConfig } from './catalog/signer';
import { CONFIG, DATABASE, SIGNER } from './tokens';

export interface AppDeps {
  config: Config;
  database?: Database;
}

@Module({})
export class AppModule {
  static create(deps: AppDeps): DynamicModule {
    const database =
      deps.database ?? Database.connect(deps.config.DATABASE_URL_ADMIN);
    return {
      module: AppModule,
      controllers: [
        ProbeController,
        AuthController,
        EnrollmentController,
        AdminsController,
        RolesController,
        ContentController,
        OperationsController,
        CatalogController,
        SafetyController,
      ],
      providers: [
        { provide: CONFIG, useValue: deps.config },
        { provide: DATABASE, useValue: database },
        {
          provide: SIGNER,
          useValue: keyringFromConfig(deps.config),
        },
        { provide: APP_FILTER, useClass: ErrorFilter },
        SessionService,
      ],
    };
  }
}

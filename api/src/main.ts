import 'reflect-metadata';
import { RequestMethod } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { AppModule } from './app.module';
import { loadConfig } from './config';

export function configure(app: NestExpressApplication) {
  app.disable('x-powered-by');
  app.useBodyParser('json', { limit: '32kb' });
  app.set('trust proxy', false);
  app.setGlobalPrefix('admin/v1', {
    exclude: [{ path: 'health/(.*)', method: RequestMethod.GET }],
  });
  app.use(
    (
      _req: unknown,
      res: { setHeader(k: string, v: string): void },
      next: () => void,
    ) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Referrer-Policy', 'no-referrer');
      next();
    },
  );
  return app;
}

async function bootstrap() {
  const config = loadConfig();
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

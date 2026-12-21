import { bootstrapApplication } from '@angular/platform-browser';
import { provideTransloco, type TranslocoLoader } from '@jsverse/transloco';
import { of } from 'rxjs';
import { IB_THEME_APP_ID } from '@identity/ui/theme';
import { AdminApi } from './app/core/contracts';
import { OperatorApi } from './app/core/operator-api';
import { english } from './app/core/english';

class AdminLanguage implements TranslocoLoader {
  getTranslation() {
    return of(english);
  }
}
const language = provideTransloco({
  config: { availableLangs: ['en-IN'], defaultLang: 'en-IN', prodMode: true },
  loader: AdminLanguage,
});
const theme = { provide: IB_THEME_APP_ID, useValue: 'identity-admin' };

async function start() {
  if (location.hostname === '127.0.0.1' && document.querySelector('identity-admin[data-maintenance]')) {
    const launch = location.hash.slice(1);
    history.replaceState(null, '', location.pathname);
    const { Maintenance, MaintenanceApi } = await import('./app/maintenance/maintenance');
    await bootstrapApplication(Maintenance, {
      providers: [theme, language, { provide: MaintenanceApi, useValue: new MaintenanceApi(launch) }],
    });
    return;
  }
  const { MainShell } = await import('./app/main-shell');
  await bootstrapApplication(MainShell, {
    providers: [theme, language, { provide: AdminApi, useClass: OperatorApi }],
  });
}

void start();

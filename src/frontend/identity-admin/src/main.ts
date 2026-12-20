import { bootstrapApplication } from '@angular/platform-browser';
import { provideTransloco, type TranslocoLoader } from '@jsverse/transloco';
import { of } from 'rxjs';
import { IB_THEME_APP_ID } from '@identity/ui/theme';
import { AdminApi } from './app/core/contracts';
import { OperatorApi } from './app/core/operator-api';
import { MainShell } from './app/main-shell';
import { english } from './app/core/english';

class AdminLanguage implements TranslocoLoader {
  getTranslation() {
    return of(english);
  }
}
void bootstrapApplication(MainShell, {
  providers: [
    { provide: IB_THEME_APP_ID, useValue: 'identity-admin' },
    { provide: AdminApi, useClass: OperatorApi },
    provideTransloco({
      config: { availableLangs: ['en-IN'], defaultLang: 'en-IN', prodMode: true },
      loader: AdminLanguage,
    }),
  ],
});

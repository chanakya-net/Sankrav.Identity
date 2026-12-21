import type { Row, Workspace } from './contracts';

const activities = new Map<string, string>([
  ['login', 'Operator signed in'],
  ['logout', 'Operator signed out'],
  ['users.search', 'Searched users'],
  ['disable', 'Disabled account'],
  ['enable', 'Re-enabled account'],
  ['close', 'Permanently closed account'],
  ['withdraw-contact-verification', 'Withdrew contact verification'],
  ['applications.invitation-limit', 'Changed invitation limit'],
  ['servers.approve', 'Submitted server approval'],
  ['servers.reject', 'Submitted server rejection'],
  ['servers.denied', 'Server change rejected'],
  ['servers.change', 'Requested server update'],
  ['servers.request', 'Requested server approval'],
  ['servers.renew', 'Requested server renewal'],
  ['servers.withdraw', 'Withdrew server request'],
  ['applications.enable', 'Enabled application sign-in'],
  ['applications.disable', 'Disabled application sign-in'],
  ['settings.request-on', 'Requested enabling a feature'],
  ['settings.request-off', 'Requested disabling a feature'],
  ['settings.approve', 'Approved a rollout change'],
  ['settings.reject', 'Rejected a rollout change'],
  ['settings.cancel', 'Cancelled a rollout change'],
  ['settings.enable', 'Turned on a feature'],
  ['settings.disable', 'Turned off a feature'],
  ['keys.register-next', 'Registered next signing key'],
  ['keys.promote', 'Activated signing key'],
  ['keys.deny', 'Blocked signing key'],
  ['keys.retire', 'Retired signing key'],
  ['events.pause', 'Paused delivery'],
  ['events.resume', 'Resumed delivery'],
  ['events.replay', 'Requested event replay'],
]);
const settings = new Map<string, string>([
  ['client_emergency_disable', 'Emergency application shutdown'],
  ['closure_processing', 'Permanent account closure'],
  ['event_delivery', 'Account event delivery'],
  ['mfa_customer_mandatory', 'Require two-step sign-in for customers'],
  ['mfa_enrollment_available', 'Allow authenticator setup'],
  ['recovery_activation', 'Activate customer factor recovery'],
  ['passkeys', 'Passkey sign-in'],
  ['sms_delivery', 'Text message delivery'],
]);
const productNames = new Map<string, string>([
  ['retail', 'Sankrav Retail'],
  ['garage', 'Sankrav Garage'],
  ['messages', 'Sankrav Messages'],
  ['stub', 'Test application'],
  ['messages-sim', 'Sankrav Messages (simulation)'],
  ['messages-metatest', 'Sankrav Messages (MetaTest)'],
]);
const timestamp = new Intl.DateTimeFormat('en-IN', {
  timeZone: 'UTC',
  day: '2-digit',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});

function readable(raw: string) {
  const words = raw
    .replace(/[_.:-]+/g, ' ')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}
export function productName(id: string) {
  return productNames.get(id) ?? readable(id);
}
function utc(raw: string) {
  const value = new Date(raw.replace(' ', 'T').replace(/([+-]\d\d)$/, '$1:00'));
  return Number.isNaN(value.getTime()) ? raw : timestamp.format(value);
}
function operator(id: string) {
  if (id === 'system:seed') return 'Initial setup';
  if (id === 'unknown') return 'Unrecognized operator';
  if (id.startsWith('job:')) return 'Deployment job';
  return id;
}
function activityDetail(row: Row) {
  const search = /^Filter (\w+), returned (\d+)$/.exec(row.detail);
  if (row.title === 'users.search' && search) {
    const status = search[1] === 'all' ? 'All accounts' : readable(search[1]) + ' accounts';
    return status + ' · ' + search[2] + (search[2] === '1' ? ' result' : ' results');
  }
  if (row.title === 'login')
    return row.detail === 'Rejected'
      ? 'Credentials or authenticator code rejected.'
      : 'Verified with an authenticator.';
  const target = row.detail.split(' ')[0];
  const setting = settings.get(target);
  if (row.title.startsWith('settings.') && setting) return setting + ' · ' + row.detail.slice(target.length).trim();
  const ids = /^([a-f0-9-]{36}) · ([a-f0-9-]{36}) · (.+)$/i.exec(row.detail);
  if (ids) {
    const label = row.title.startsWith('operator.') ? 'Target reference: ' : 'Account ID: ';
    return 'Reason: ' + ids[3] + '\n' + label + ids[1] + '\nOperation ID: ' + ids[2];
  }
  return row.detail
    .replace(/^product_events:/, 'Product events for ')
    .replace(/^client_logout:/, 'Sign-out delivery for ')
    .replace(/^oidc:/, 'Sign-in key ')
    .replace(/^event:/, 'Event key ');
}
function audit(row: Row): Row {
  const title =
    row.title === 'login' && row.detail === 'Rejected'
      ? 'Operator sign-in failed'
      : (activities.get(row.title) ?? readable(row.title));
  return { ...row, title, value: operator(row.value), status: utc(row.status), detail: activityDetail(row) };
}
function keyInfo(row: Row): Row {
  const [algorithm, date, verification] = row.detail.split(' / ');
  const stamp = date ? ' · Created ' + utc(date) + ' UTC' : '';
  const detail = algorithm + stamp + (verification ? '\nThe sign-in service has not verified this key yet.' : '');
  return { ...row, detail, value: row.value === 'OIDC' ? 'Sign-in (OpenID Connect)' : 'Event delivery' };
}
function keyTarget(raw: string) {
  return raw
    .split('-')
    .map((word) => (word === 'stub' ? 'Test' : readable(word)))
    .join(' ');
}
function delivery(row: Row): Row {
  const logout = row.id.startsWith('client_logout:');
  const title = logout ? keyTarget(row.title) : productName(row.title);
  const prefix = logout ? 'Client ID: ' : 'Product ID: ';
  const value = logout ? 'Sign-out notifications' : 'Account events';
  return { ...row, title, value, detail: prefix + row.title + (row.detail ? '\n' + row.detail : '') };
}
function application(row: Row): Row {
  const [product, platform] = row.value.split(' / ');
  return {
    ...row,
    value: [productName(product), readable(platform ?? '')].filter(Boolean).join(' · '),
    detail: row.detail
      .replace(/^Client /, 'Client ID: ')
      .replace('\nOwner ', '\nOwner: ')
      .replace('\nlocal / ', '\nLocal / '),
  };
}
export function displayRow(area: Workspace, row: Row): Row {
  switch (area) {
    case 'audit':
      return audit(row);
    case 'settings':
      return {
        ...row,
        title: settings.get(row.id) ?? readable(row.title),
        value: operator(row.value),
        detail: row.detail.replace(/Updated (.+)$/, (_, date: string) => 'Updated ' + utc(date) + ' UTC'),
      };
    case 'applications':
      return application(row);
    case 'events':
      return delivery(row);
    case 'keys':
      return keyInfo(row);
    default:
      return row;
  }
}

export const servers = {
  intro: 'A server is the application backend that handles sign-in callbacks, account events and sign-out.',
  add: 'Add server',
  change: 'Update server',
  current: 'Current server',
  proposed: 'Proposed details',
  changeHelp:
    'To update DNS, keep both hostnames and submit the request after DNS changes. To rotate the certificate, ' +
    'enter the new fingerprint and connect the replacement to the publisher before approval.',
  changeImpact:
    'Approval immediately transfers access to this server’s active credentials to the proposed certificate. ' +
    'Keep web addresses in use by existing applications. Publish an application revision to switch private delivery. ' +
    'Pending application reviews may need to restart.',
  extraOrigins: 'Additional web addresses (optional)',
  extraHelp: 'Enter one HTTPS address per line. You can add up to 11 more addresses.',

  missingZone:
    'Server requests and renewals are unavailable. Ask the platform team to configure the DNS zone ' +
    '(Publishing:Zone) on Admin and Publisher, then refresh status.',
  refresh: 'Refresh status',
  return: 'Return to saved draft',
  apps: 'Open Applications',
  unavailable: 'Loading servers…',
  empty: 'No approved servers yet',
  before: 'Before you start',
  needs: 'Ask the application engineer for the following details from the running backend.',
  adapter: 'The Identity adapter must use a dedicated client certificate and connect to this environment’s publisher.',
  routes: 'The network owner must set up separate public and private HTTPS addresses with trusted certificates.',
  process:
    'A different operator checks the owner, certificate and both addresses. Approval makes the server available in Applications.',
  select:
    'Choose an approved, unassigned server for a new product. An additional client uses its product’s existing server.',
  limited: 'Ask a platform operator with application management access to request approval.',
  saved: 'Your draft is saved. Return to it after approval to choose the server.',
  identification: 'Server identity',
  workload: 'Server ID',
  workloadHelp:
    'Ask the deployment owner for the Identity adapter’s Workload value, for example inventory-web-prod. ' +
    'The team chooses this ID and shares it across replicas. An Azure resource ID or web address won’t work here.',
  owner: 'Owning team',
  ownerHelp: 'Use the team name in the platform inventory, for example Inventory Operations.',
  certificate: 'Client certificate fingerprint (SHA-256)',
  certificateHelp:
    'Use the 64 hexadecimal digits from the server’s client certificate. Never enter a private key or password.',
  addresses: 'Connection addresses',
  zone: 'Use HTTPS addresses ending in .{{zone}} without a path, port or trailing slash.',
  publicOrigin: 'Public web address',
  publicHelp: 'Where users return after signing in, for example https://inventory.{{zone}}',
  receiverOrigin: 'Private receiver address',
  privateHelp: 'Only the Identity network should reach this service, for example https://events.{{zone}}',
  preview: 'Review details',
  confirm: 'Confirm the exact details for this environment. Enter your password and a fresh authenticator code.',
  review: {
    request: 'Request server approval',
    change: 'Review server update',
    renew: 'Renew server approval',
    withdraw: 'Withdraw request',
  },
  action: {
    request: 'Send request',
    change: 'Send update for review',
    renew: 'Send renewal request',
    withdraw: 'Confirm withdrawal',
  },
  withdrawHelp: 'This stops the pending request. Existing approvals stay in place.',
  renewHelp: 'Renewal keeps the same server details. Pending application reviews may need to restart after renewal.',
  edit: 'Edit details',
  cancel: 'Cancel',
  retry: 'Retry same request',
  sent: 'Request recorded. A different operator must review this request in Servers.',
  removed: 'Request withdrawn.',
  pending: 'Awaiting verification',
  waiting:
    'Waiting for the backend. Ask its engineer to check the adapter’s client certificate and connection to /binding.',
  seen: 'The backend connected with this certificate in the last five minutes.',
  reviewGuide:
    'A different platform operator with approval access must review each request here. ' +
    'Refresh status to see the latest checks and decisions.',
  timing: 'Requests last 24 hours. Approval lasts up to 30 days.',
  requestedBy: 'Requested by',
  reviewedBy: 'Reviewed by',
  reviewing: 'A decision is being processed. Refresh status shortly.',
  approve: 'Approve',
  reject: 'Reject',
  approveHeading: 'Approve server',
  rejectHeading: 'Reject request',
  verify:
    'Check the owning team, domain ownership, certificate fingerprint and network addresses against independent deployment records.',
  unknownAddresses: 'No verified addresses available',
  approveHelp:
    'Approval makes this server eligible for application setup. Publishing still requires a separate review.',
  rejectHelp: 'Rejection closes this request. Existing approvals stay in place.',
  evidence: 'Evidence reference',
  evidenceHelp:
    'Enter a deployment record or ticket ID. Use 4–120 letters, digits, dots, underscores or hyphens. Omit secrets and URLs.',
  affirm: 'I verified the owner, domains, certificate and addresses against independent deployment records.',
  affirmReject: 'I reviewed this request and recorded the reason for rejection in the referenced ticket.',
  confirmApproval: 'Confirm approval',
  confirmRejection: 'Confirm rejection',
  checkAgain: 'Check decision status',
  retryDecision: 'Retry same decision',
  back: 'Back to servers',
  declined: 'Server request rejected.',
  check: {
    ready: 'Network checks passed.',
    waiting: 'Automatic checks pending. Refresh status shortly.',
    certificate:
      'The certificate is expired or the backend stopped connecting. Check the certificate and reconnect the adapter.',
    dns: 'DNS lookup failed. Ask the network owner to check both hostnames.',
    network: 'The addresses failed network checks. Ask the network owner to verify the public and private ranges.',
    inUse: 'A registered callback or sign-out still uses a removed address. Republish the application first.',
    invalid: 'Server details failed validation. Verify the request with the deployment owner.',
    addresses:
      'The DNS addresses changed. For renewal, restore the previously approved addresses or coordinate a change ' +
      'with the network owner. Otherwise, refresh status and compare the addresses with the deployment record.',
    expiry:
      'Renewal cannot extend the current approval. Retry within 30 days of expiry or ask the server owner to rotate the certificate.',
    conflict: 'This request changed. Return to the server list for current details.',
    unavailable: 'Verification is temporarily unavailable. Check the latest status before trying again.',
    denied: 'You no longer have access to this decision. Check your approval permissions.',
    credentials: 'Check your password and enter a fresh authenticator code.',
    rateLimit: 'Too many attempts. Wait a minute before trying again.',
    processing: 'The decision is still pending. Check its status again shortly.',
  },
  withdraw: 'Withdraw request',
  directory: 'Server directory',
  expires: 'Valid until',
  expired: 'Expired',
  unassigned: 'Unassigned',
  assigned: 'Assigned to',
  approved: 'Approved',
  approvedNotice: 'Server approved.',
  details: 'Connection details',
  renew: 'Request renewal',
  multi: 'Ask the directory authority to renew this server with multiple public addresses.',
  history: 'Previous requests',
  state: { declined: 'Declined', withdrawn: 'Withdrawn', expired: 'Expired', approved: 'Approved', pending: 'Pending' },
  error: {
    workload: 'Use 2–90 lowercase letters, digits, dots or hyphens. Start with a letter or digit.',
    owner: 'Use 2–90 letters, digits, spaces, dots, underscores or hyphens.',
    extraOrigins: 'Enter up to 11 distinct, additional HTTPS addresses in the allowed domain, one per line.',
    publicOrigin: 'Use a public HTTPS address in the allowed domain without a path, port or trailing slash.',
    receiverOrigin:
      'Use a different private HTTPS address in the allowed domain without a path, port or trailing slash.',
    certificate: 'Enter the SHA-256 fingerprint as 64 hexadecimal digits, with optional colon separators.',
    invalid: 'Check the server details with the application engineer.',
    conflict: 'The server or request changed, or these details are in use. Refresh status before trying again.',
    denied: 'Check your permissions and password. Use a fresh authenticator code.',
    unavailable: 'Cannot confirm the latest status. Retry or refresh before submitting another request.',
  },
};

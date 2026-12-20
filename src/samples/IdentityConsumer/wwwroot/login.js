const statusText = document.querySelector('[role=status]');
const encode = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
async function post(action, value) {
  const csrf = await (await fetch('/csrf')).text();
  const response = await fetch('/auth/identity/' + action, {
    method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF': csrf}, body: JSON.stringify(value),
  });
  if (!response.ok) throw new Error();
  return response.json();
}
function failed() { statusText.textContent = 'Verification failed. Start again.'; }
document.querySelector('button').onclick = async () => {
  try {
    const secret = encode(crypto.getRandomValues(new Uint8Array(32)));
    sessionStorage.setItem('tab', secret);
    const tabDigest = encode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret))));
    location.assign((await post('start', {tabDigest, returnPage:'/'})).navigationUrl);
  } catch { failed(); }
};
const query = new URLSearchParams(location.search);
history.replaceState(null, '', '/');
if (query.has('error')) failed();
if (query.get('complete') === '1') {
  const tabSecret = sessionStorage.getItem('tab');
  sessionStorage.removeItem('tab');
  post('complete', {tabSecret}).then(r => {statusText.textContent = r.allowed ? 'Approved locally' : 'Access denied';}).catch(failed);
}

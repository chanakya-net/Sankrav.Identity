(() => {
  const form = document.querySelector('form[data-passkey]');
  if (!form) return;
  const button = form.querySelector('button');
  const message = form.querySelector('[role=alert]');
  const login = form.elements.login.value === 'true';
  const supported = window.PublicKeyCredential && PublicKeyCredential.parseRequestOptionsFromJSON &&
    PublicKeyCredential.parseCreationOptionsFromJSON && PublicKeyCredential.prototype.toJSON;
  if (!supported) {
    message.hidden = false;
    return;
  }
  button.disabled = false;
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    message.hidden = true;
    try {
      const url = new URL(form.action);
      url.searchParams.set('handler', 'Options');
      const response = await fetch(url, {
        method: 'POST', credentials: 'same-origin', redirect: 'error', body: new URLSearchParams(new FormData(form))
      });
      if (!response.ok) throw new Error();
      const options = await response.json();
      const credential = login
        ? await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) })
        : await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) });
      form.elements.credential.value = JSON.stringify(credential.toJSON());
      form.submit();
    } catch {
      message.hidden = false;
      button.disabled = false;
    }
  });
})();

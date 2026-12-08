const button = document.querySelector('#continue');
button.addEventListener('click', async () => {
  button.disabled = true;
  const status = document.querySelector('[role=status]');
  try {
    const csrf = document.cookie.split(';').map(v => v.trim()).find(v => v.startsWith('csrf='))?.slice(5);
    if (!csrf) throw new Error();
    const result = await fetch(button.dataset.endpoint, { method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify({ id: button.dataset.challenge, query: location.search.slice(1) }) });
    if (!result.ok) throw new Error();
    const post = await result.json();
    if (new URL(post.destination).protocol !== 'https:') throw new Error();
    const form = document.createElement('form');
    form.method = 'POST'; form.action = post.destination;
    for (const [name, value] of [['SAMLResponse', post.saml_response], ['RelayState', post.relay_state]]) {
      if (value === null) continue;
      const input = document.createElement('input'); input.type = 'hidden'; input.name = name; input.value = value; form.append(input);
    }
    document.body.append(form); form.submit();
  } catch {
    status.textContent = 'Sign-in was not released. Complete verification, or restart at the application if the request has expired.';
    button.disabled = false;
  }
});

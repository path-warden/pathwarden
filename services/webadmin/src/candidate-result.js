// Runs on Pathwarden's callback origin, not in the cross-site SAML POST.
// Never send protocol material anywhere except the fixed authenticated result route.
(async () => {
    const status = document.querySelector('[role=status]');
    let publish = false;
    try {
        const node = document.getElementById('callback');
        publish = node.dataset.purpose === 'publish';
        const {state, code, error, connector} = JSON.parse(node.textContent);
        node.remove();
        history.replaceState(null, '', '/web/admin/okta');
        const key = `${publish ? 'okta-publish' : 'okta-test'}:${state}`;
        const target = JSON.parse(sessionStorage.getItem(key));
        sessionStorage.removeItem(key);
        const segment = /^[A-Za-z0-9_-]{1,128}$/;
        if (!target || !segment.test(target.tenant) || !segment.test(target.id)) throw new Error();
        const {tenant, id, expected_revision, candidate_revision} = target;
        const csrf = document.cookie.split(';').map(v => v.trim()).find(v => v.startsWith('csrf='))?.slice(5);
        if (!csrf) throw new Error();
        if (publish && (error || !code || !segment.test(connector))) throw new Error();
        const route = publish ? 'publish/finish' : 'candidate/result';
        const proof = publish ? {code, connector} : {code: code || null, error};
        const response = await fetch(`/admin/v1/okta/${tenant}/${id}/${route}`, {
            method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
            headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID()},
            body: JSON.stringify({expected_revision, candidate_revision, state, ...proof})
        });
        if (!response.ok) throw new Error();
        if (publish) {
            status.textContent = `Candidate revision ${candidate_revision} published.`;
            return;
        }
        const {passed, category, effective_roles} = await response.json();
        if (!passed) {
            const reasons = {
                Configuration: 'Invalid connector configuration', State: 'Invalid login state',
                UpstreamDenied: 'Identity provider denied login', UpstreamUnavailable: 'Identity provider unavailable',
                Protocol: 'Invalid provider response', Token: 'Token verification failed',
                Mapping: 'No authorized role mapping',
            };
            status.textContent = `Candidate revision ${candidate_revision} failed: ${reasons[category] ?? 'Verification failed'}.`;
            return;
        }
        status.textContent = `Candidate revision ${candidate_revision} passed. Effective roles: ${effective_roles.join(', ')}. No login credential issued; the active connector is unchanged.`;
    } catch {
        status.textContent = publish
            ? 'Publication was not confirmed. Return to enrollment and refresh status before trying again.'
            : 'Candidate test failed or expired. Return to enrollment to start a new test.';
    }
})();

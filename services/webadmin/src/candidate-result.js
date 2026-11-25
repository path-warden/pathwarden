// Runs on Pathwarden's callback origin, not in the cross-site SAML POST.
// Never send protocol material anywhere except the fixed authenticated result route.
(async () => {
    const status = document.querySelector('[role=status]');
    let publish = false;
    let action = false;
    try {
        const node = document.getElementById('callback');
        publish = node.dataset.purpose === 'publish';
        action = node.dataset.purpose === 'action';
        const {state, code, error, connector} = JSON.parse(node.textContent);
        node.remove();
        if (action) {
            history.replaceState(null, '', '/web');
            const link = document.querySelector('a');
            link.href = '/web';
            link.textContent = 'Return to portal';
            const csrf = document.cookie.split(';').map(v => v.trim()).find(v => v.startsWith('csrf='))?.slice(5);
            if (!csrf || error || !code) throw new Error();
            const response = await fetch('/web/api/actions/provider-return', {
                method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
                headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf},
                body: JSON.stringify({state, code, error: null, connector}),
            });
            if (!response.ok) throw new Error();
            status.textContent = 'Approved. Return to the application that requested this action.';
            return;
        }
        const generic = !publish && sessionStorage.getItem(`sso-test:${state}`) !== null;
        const home = generic ? '/web/admin/connectors' : '/web/admin/okta';
        history.replaceState(null, '', home);
        document.querySelector('a').href = home;
        const key = `${generic ? 'sso-test' : publish ? 'okta-publish' : 'okta-test'}:${state}`;
        const target = JSON.parse(sessionStorage.getItem(key));
        sessionStorage.removeItem(key);
        const segment = /^[A-Za-z0-9_.-]{1,128}$/;
        const valid = value => typeof value === 'string' && segment.test(value) && value !== '.' && value !== '..';
        if (!target || !valid(target.id) || (!generic && !valid(target.tenant)) || (!publish && target.id !== connector)) throw new Error();
        const {tenant, id, expected_revision, candidate_revision} = target;
        const csrf = document.cookie.split(';').map(v => v.trim()).find(v => v.startsWith('csrf='))?.slice(5);
        if (!csrf) throw new Error();
        if (publish && (error || !code || !segment.test(connector))) throw new Error();
        const route = publish ? 'publish/finish' : 'candidate/result';
        const proof = publish ? {code, connector} : {code: code || null, error};
        const base = generic ? `/admin/v1/connectors/${encodeURIComponent(id)}` :
            `/admin/v1/okta/${encodeURIComponent(tenant)}/${encodeURIComponent(id)}`;
        const response = await fetch(`${base}/${route}`, {
            method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
            headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID()},
            body: JSON.stringify({expected_revision, candidate_revision, state, ...proof})
        });
        if (!response.ok) throw new Error();
        if (publish) {
            status.textContent = `Candidate revision ${candidate_revision} published.`;
            return;
        }
        const {passed, category, effective_roles, explanation} = await response.json();
        const mapping = explanation ? ` Mapping: ${explanation.outcome}; rules: ${explanation.matched_rule_ids.join(', ') || 'none'}; released traits: ${explanation.released_traits.join(', ') || 'none'}.` : '';
        if (!passed) {
            const reasons = {
                Configuration: 'Invalid connector configuration', State: 'Invalid login state',
                UpstreamDenied: 'Identity provider denied login', UpstreamUnavailable: 'Identity provider unavailable',
                Protocol: 'Invalid provider response', Token: 'Token verification failed',
                Mapping: 'No authorized role mapping',
                RestrictedVisibility: 'Approve organization SSO access and verify read:org scope',
                RateLimited: 'GitHub quota exhausted; retry after the quota resets',
            };
            status.textContent = `Candidate revision ${candidate_revision} failed: ${reasons[category] ?? 'Verification failed'}.${mapping}`;
            return;
        }
        status.textContent = `Candidate revision ${candidate_revision} passed. Effective roles: ${effective_roles.join(', ')}. No login credential issued; the active connector is unchanged.${mapping}`;
    } catch {
        if (action) {
            status.textContent = 'Action was not approved. Return to the requesting application.';
            return;
        }
        status.textContent = publish
            ? 'Publication was not confirmed. Return to enrollment and refresh status before trying again.'
            : 'Candidate test failed or expired. Return to enrollment to start a new test.';
    }
})();

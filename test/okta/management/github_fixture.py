"""Synthetic GHES wire subset on the isolated fixture's TLS origin. No upstream access."""
from secrets import token_hex
from urllib.parse import parse_qs, urlencode

CALLBACK = 'https://pw.test/web/sso/test-ghes/callback'
CODES = set()


def dispatch(handler, url):
    if handler.command == 'GET' and url.path == '/login/oauth/authorize':
        q = parse_qs(url.query)
        if q.get('client_id') != ['fixture-github'] or q.get('redirect_uri') != [CALLBACK] or len(q.get('state', [])) != 1:
            return handler.reply(400)
        code = token_hex(24)
        CODES.add(code)
        args = urlencode({'code': code, 'state': q['state'][0]})
        return handler.reply(302, headers={'Location': CALLBACK+'?'+args})
    if handler.command == 'POST' and url.path == '/login/oauth/access_token':
        form = parse_qs(handler.body())
        if (form.get('redirect_uri') != [CALLBACK] or form.get('client_id') != ['fixture-github'] or
                form.get('client_secret') != ['synthetic-ghes-only'] or form.get('code', [''])[0] not in CODES):
            return handler.reply(403)
        CODES.remove(form['code'][0])
        return handler.reply(200, {'access_token': 'offline-membership-only'})
    if handler.command != 'GET' or handler.headers.get('Authorization') != 'Bearer offline-membership-only':
        return handler.reply(403)
    if url.path == '/api/v3/user':
        return handler.reply(200, {'login': 'fixture-member', 'id': 712})
    if url.path == '/api/v3/user/orgs':
        return handler.reply(200, [{'login':'engineering'}])
    if url.path == '/api/v3/user/teams':
        page = int(parse_qs(url.query).get('page', ['1'])[0])
        rows = {1: ['unmapped'], 2: ['platform'], 3: []}
        link = {'Link': f'<{handler.server.fixture.origin}{url.path}?page={page+1}>; rel="next"'} if page < 3 else {}
        return handler.reply(200, [{'slug': slug, 'organization': {'login':'engineering'}} for slug in rows[page]], link)
    return handler.reply(404)

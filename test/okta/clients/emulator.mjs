import {createEmulator} from 'api-emulator';
import {fileURLToPath} from 'node:url';

// The emulator is used for inventory reads, never as the oracle for assignment ownership.
const server = await createEmulator({service: 'okta', port: 4000,
  plugins: [fileURLToPath(import.meta.resolve('@api-emulator/okta'))],
  baseUrl: 'http://management:4000',
  seed: {tokens: {offline_inventory: {login: 'synthetic.operator', scopes: ['okta.users.read','okta.groups.read','okta.apps.read']}},
    okta: {users: [{okta_id: '00uFixture',login: 'operator@fixture.test'}],
      apps: [{okta_id:'0oaFixture', name:'offline-workforce'}]}}});
process.on('SIGTERM', () => server.close());

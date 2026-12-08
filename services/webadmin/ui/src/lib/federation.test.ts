import { describe, expect, it } from 'vitest';
import { buildFederationArtifacts } from './federation';

describe('buildFederationArtifacts', () => {
	it('identifies the intended leaf without placing the token in Helm values', () => {
		const artifacts = buildFederationArtifacts({
			leafName: 'leaf-east',
			rootName: 'root-prod',
			rootAddr: 'root.example.com:443',
			tunnelAddr: 'root.example.com:443',
			roleMap: 'remote=local;ops=reader'
		});

		expect(artifacts.helmValues).toContain('"leaf-east"');
		expect(artifacts.helmValues).toContain('name: "root-prod"');
		expect(artifacts.helmValues).not.toContain('FEDERATION_TOKEN');
		expect(artifacts.joinCommand).toContain('--root-ca-file "${PATHWARD_FEDERATION_ROOT_CA:?');
		expect(artifacts.joinCommand).toContain('--root-recovery-ca-file "${PATHWARD_FEDERATION_ROOT_RECOVERY_CA:?');
		expect(artifacts.joinCommand).toContain('--token "${FEDERATION_TOKEN:?');
		expect(artifacts.joinCommand).toContain("--map 'remote=local;ops=reader'");
	});
});

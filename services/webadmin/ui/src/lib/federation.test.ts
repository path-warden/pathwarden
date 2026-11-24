import { describe, expect, it } from 'vitest';
import { buildFederationArtifacts } from './federation';

describe('buildFederationArtifacts', () => {
	it('identifies the intended leaf without placing the token in Helm values', () => {
		const artifacts = buildFederationArtifacts({
			leafName: 'leaf-east',
			rootName: 'root-prod',
			rootAddr: 'root.example.com:443',
			tunnelAddr: 'root.example.com:443',
			roleMap: 'remote=local',
			token: 'join-secret'
		});

		expect(artifacts.helmValues).toContain('Intended leaf cluster: leaf-east');
		expect(artifacts.helmValues).toContain('name: "root-prod"');
		expect(artifacts.helmValues).not.toContain('join-secret');
		expect(artifacts.joinCommand).toContain('Run on leaf cluster "leaf-east"');
		expect(artifacts.joinCommand).toContain('--token join-secret');
	});
});

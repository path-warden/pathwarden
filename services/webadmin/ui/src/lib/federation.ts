export interface FederationArtifactInput {
	leafName: string;
	rootName: string;
	rootAddr: string;
	tunnelAddr: string;
	roleMap: string;
	token: string;
}

export interface FederationArtifacts {
	helmValues: string;
	joinCommand: string;
}

/** Build the copyable leaf-join artifacts while keeping the token out of Helm/ConfigMap values. */
export function buildFederationArtifacts(input: FederationArtifactInput): FederationArtifacts {
	const roleMap = input.roleMap.trim();
	const roleMapLine = roleMap ? `  roleMap: "${roleMap}"\n` : '';
	const mapArg = roleMap ? ` \\\n  --map ${roleMap}` : '';

	return {
		helmValues:
			`# Intended leaf cluster: ${input.leafName}\n` +
			`federation:\n` +
			`  name: "${input.rootName}"\n` +
			`  rootAddr: "${input.rootAddr}"\n` +
			`  tunnelAddr: "${input.tunnelAddr}"\n` +
			roleMapLine +
			`# Supply the join token separately via secrets.federationToken; do not commit it here.`,
		joinCommand:
			`# Run on leaf cluster "${input.leafName}"\n` +
			`pathwardctl federation join \\\n` +
			`  --name ${input.rootName} \\\n` +
			`  --root-addr ${input.rootAddr} \\\n` +
			`  --tunnel-addr ${input.tunnelAddr} \\\n` +
			`  --token ${input.token}` +
			mapArg
	};
}

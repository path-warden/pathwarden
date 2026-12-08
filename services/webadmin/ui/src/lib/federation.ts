export interface FederationArtifactInput {
	leafName: string;
	rootName: string;
	rootAddr: string;
	tunnelAddr: string;
	roleMap: string;
}

export interface FederationArtifacts {
	helmValues: string;
	joinCommand: string;
}

/** Build the copyable leaf-join artifacts while keeping the token out of Helm/ConfigMap values. */
export function buildFederationArtifacts(input: FederationArtifactInput): FederationArtifacts {
	const roleMap = input.roleMap.trim();
	const roleMapLine = roleMap ? `  roleMap: ${JSON.stringify(roleMap)}\n` : '';
	const shellArg = (value: string) => `'${value.replaceAll("'", "'\\''")}'`;
	const mapArg = roleMap ? ` \\\n  --map ${shellArg(roleMap)}` : '';

	return {
		helmValues:
			`# Legacy integration chart only. Intended leaf: ${JSON.stringify(input.leafName)}\n` +
			`# Not a complete install: separate verified root TLS and recovery CA mounts are required.\n` +
			`federation:\n` +
			`  name: ${JSON.stringify(input.rootName)}\n` +
			`  rootAddr: ${JSON.stringify(input.rootAddr)}\n` +
			`  tunnelAddr: ${JSON.stringify(input.tunnelAddr)}\n` +
			roleMapLine +
			`# Keep the single-use token out of this snippet; use the manual CLI procedure below.`,
		joinCommand:
			`# Use the leaf admin's PATHWARDCTL_PROXY_ADDR, PATHWARDCTL_CERT, PATHWARDCTL_KEY and PATHWARDCTL_TRUST.\n` +
			`pathwardctl federation join \\\n` +
			`  --name ${shellArg(input.rootName)} \\\n` +
			`  --root-addr ${shellArg(input.rootAddr)} \\\n` +
			`  --tunnel-addr ${shellArg(input.tunnelAddr)} \\\n` +
			`  --root-ca-file "\${PATHWARD_FEDERATION_ROOT_CA:?set verified TLS CA file path}" \\\n` +
			`  --root-recovery-ca-file "\${PATHWARD_FEDERATION_ROOT_RECOVERY_CA:?set independent recovery CA file path}" \\\n` +
			`  --token "\${FEDERATION_TOKEN:?supply single-use token separately}"` +
			mapArg
	};
}

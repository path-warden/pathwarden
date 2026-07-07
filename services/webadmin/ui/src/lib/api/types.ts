// Response shapes for the /admin/v1 API (mirrors the pw-webadmin handlers).

export interface Overview {
	relays: number;
	hosts: number;
	connectors: number;
	pathways: Record<string, number>;
	auth_healthy: boolean | null;
	proxy_healthy: boolean | null;
	health_details: string[];
}

export interface Metrics {
	pathways_by_backend?: Record<string, number>;
	relays_by_kind?: Record<string, number>;
	[k: string]: unknown;
}

export interface Relay {
	id: string;
	kind: string;
	connected_at_unix: number;
}

export interface Host {
	host_id: string;
	in_use: number;
	capacity: number;
	unbounded: boolean;
	labels: Record<string, string>;
}

export interface Pathway {
	id: string;
	owner: string;
	backend: string;
	host_id?: string | null;
	status: string;
	expires_at_unix: number;
}

export interface Connector {
	name: string;
	issuer: string;
	scopes: string;
	login_path: string;
}

export interface Rule {
	resources?: string[];
	actions?: string[];
	labels?: Record<string, string>;
}
export interface Role {
	name: string;
	origin: string;
	allow?: Rule[];
	deny?: Rule[];
	editable: boolean;
}

export interface ScimUser {
	userName?: string;
	name?: string;
}
export interface Group {
	name: string;
	members?: string[];
}

export interface WebUser {
	username: string;
	roles?: string[];
}

export interface Lock {
	target: string;
	reason?: string;
}

export interface ConfigView {
	pending_restart?: string[];
	runtime_mutable_paths: string[];
	mutability?: Record<string, boolean>;
	effective: unknown;
}

export interface AuditEvent {
	kind: string;
	fields?: Record<string, unknown>;
}

/** Public connector descriptor for the login page (GET /web/auth/connectors). */
export interface LoginConnector {
	name: string;
	login_path: string;
}

// --- trusted clusters (federation) -----------------------------------------------------------

/** A leaf cluster connected to this (root) cluster. */
export interface RemoteCluster {
	name: string;
	enabled: boolean;
	online: boolean;
	created_at_unix: number;
}

export interface RoleMapEntry {
	remote: string;
	local: string[];
}

/** A root cluster this (leaf) cluster trusts. `role_map` is a transparent array of entries. */
export interface TrustedCluster {
	name: string;
	enabled: boolean;
	tunnel_addr: string;
	role_map: RoleMapEntry[];
	created_at_unix: number;
}

export interface FederationToken {
	token: string;
	/** This root cluster's name → the leaf's `federation.name` target. */
	cluster_name: string;
	/** Root proxy/auth address (host:port). */
	root_addr: string;
	/** Root tunnel address the leaf dials. */
	tunnel_addr: string;
}

// --- resources console (specs/resources-console) ---------------------------------------------

/** Counts for the Resources landing page. */
export interface ResourceSummary {
	relays: number;
	connectors: number;
	pathways: number;
	remote_clusters: number;
}

/** A connector agent (bot) known to the cluster. */
export interface ConnectorAgent {
	name: string;
	impersonate_roles: string[];
	last_join_unix: number;
	online: boolean;
}

/** One app a relay advertises (matches the relay config schema). */
export interface RelayAppEntry {
	name: string;
	uri: string;
	tcp_ports?: number[];
}

/** A stored relay definition (created-but-maybe-not-connected). */
export interface RelayDef {
	node_name: string;
	roles: string[];
	apps: RelayAppEntry[];
	created_at_unix: number;
}

/** Result of provisioning a relay: one-time token + generated YAML (token excluded from the YAML). */
export interface CreateRelayResp {
	token: string;
	yaml: string;
}

// A durable session recording's metadata (mirrors pw_recording::index::RecordingIndex).
export interface RecordingIndex {
	session_id: string;
	kind: string; // ssh-pty | ssh-exec | pathway
	user: string;
	target: string;
	command?: string | null;
	started_ms: number;
	ended_ms?: number | null;
	state: string; // active | closed | truncated | interrupted | deleting
	close_reason?: string | null;
	size_bytes: number;
	chunk_count: number;
	cols: number;
	rows: number;
}

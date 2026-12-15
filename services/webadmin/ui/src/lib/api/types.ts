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
	operation_id: string;
	generation: string;
	backend: string;
	host_id?: string | null;
	status: string;
	expires_at_unix: number;
}

export interface UnownedPathway {
	source_key: string;
	source_revision: string;
	raw_sha256: string;
	reason: string;
}

export interface CleanupStatus {
	queue: string;
	backend: string;
	identity: { runtime: { pathway_id: string; owner: string; generation: string }; provision_operation_id: string };
	attempts: number;
	pending: boolean;
	complete: boolean;
	quarantined: boolean;
	status_revision: string | null;
	reason?: string | null;
}

/** Result of hiding a pathway while runtime cleanup and quota release remain pending. */
export interface ForceHidePathwayResponse {
	status: 'cleanup_pending';
	id: string;
	quota_retained: true;
}

export interface Connector {
	name: string;
	issuer: string | null;
	kind: string;
	revision: number;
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
	default: boolean;
	label?: string;
}

export interface LoginRoute {
	preference: 'local' | 'chooser' | 'named_default';
	connector?: string;
	label?: string;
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

export interface ResourceCount {
	count: number | null;
	error: string | null;
}

/** Independently retrieved counts for the Resources landing page. */
export interface ResourceSummary {
	relays: ResourceCount;
	connectors: ResourceCount;
	pathways: ResourceCount;
	remote_clusters: ResourceCount;
}

/** A connector agent (bot) known to the cluster. */
export interface ConnectorAgent {
	name: string;
	impersonate_roles: string[];
	last_join_unix: number;
	online: boolean;
}

export interface PathwayBackendOptions {
	backends: string[];
	default_backend: string | null;
}

/** One app a relay advertises (matches the relay config schema). */
export interface RelayAppEntry {
	name: string;
	uri: string;
	tcp_ports?: number[];
	tls_ca_pems?: string[];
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
	kind: string; // ssh-pty | ssh-exec | ssh-shell | pathway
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
/** Secret-free Okta integration projection returned by the operator API. */
export interface OktaIntegration {
	publish_step_up_connector?: string | null;
	cluster: string;
	tenant: string;
	integration_id: string;
	org_id: string;
	org_origin: string;
	workforce_app_id: string;
	source: 'static' | 'managed';
	mode: 'login_only' | 'read_only' | 'managed';
	revision: number;
	candidate_revision: number | null;
	active_revision: number | null;
	pointer_revision?: string | null;
	default: boolean;
	enabled: boolean;
	prerequisites: { reader: boolean; writer: boolean; worker: boolean };
	workforce_sync?: {
		interval_secs: number; stale_after_secs: number; last_success_at: number | null;
		age_secs: number | null; stale: boolean; pending: boolean; pages_staged: number;
		failed_attempts: number; retry_not_before: number | null;
	};
}

/** Redacted lifecycle projection shared by the web and CLI operator surfaces. */
export interface OktaLifecycleProjection {
	state?: string;
	revision?: number;
	generation?: number;
	mode?: string;
	tenant?: string;
	integration_id?: string;
	org_id: string;
	active_revision: number | null;
	workforce_sync: OktaIntegration['workforce_sync'] | null;
	catalog_observed_at: number | null;
	catalog_age_secs: number | null;
	writer_registered: boolean;
	policy_version: number;
	pending: number;
	drained: number;
	local_active_subjects: number;
	pending_grants?: number;
	confirmed_assignments?: number;
	unresolved_revokes?: number;
	oldest_unresolved_revoke_since?: number | null;
	failed_assignments?: number;
	last_error?: string | null;
	nested_references?: number;
	next_action?: string;
	obligations?: unknown[];
	[key: string]: unknown;
}

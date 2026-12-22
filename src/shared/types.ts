export type Risk = "read" | "write" | "admin" | "sql";

export interface CapabilityInfo {
  methods: string[];
  risk: Risk;
}

export type CapabilityMap = Record<string, CapabilityInfo>;

export interface SealedHttpBody {
  v: 1;
  kind: "http";
  service: string;
  origin: string;
  basePath: string;
  injection: {
    header: string;
    scheme: string;
    secret: string;
  };
  capabilities: CapabilityMap;
  maxTtlSeconds: number;
  defaultTtlSeconds: number;
  allowedRequestHeaders: string[];
  maxBodyBytes: number;
  requirePasskey: boolean;
}

export type PostgresSslMode = "require" | "verify-full" | "disable";

export interface SealedPostgresBody {
  v: 1;
  kind: "postgres";
  service: string;
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  sslMode: PostgresSslMode;
  maxTtlSeconds: number;
  defaultTtlSeconds: number;
  maxBodyBytes: number;
  timeoutMs: number;
  requirePasskey: boolean;
}

export type SealedConnectionBody = SealedHttpBody | SealedPostgresBody;

export interface SealedEnvelope {
  v: 1;
  kid: string;
  enc: string;
  ct: string;
}

export interface RelayInfo {
  id: string;
  name: string;
  /** Public base URL agents use to reach this relay (for example https://relay.claimcheck.example.com). */
  url: string;
}

export interface CatalogHttpConnection {
  id: string;
  name: string;
  description: string;
  service: string;
  kind: "http" | "postgres";
  version: number;
  /** Safe public path prefix configured for an HTTP connection (not the origin or credential). */
  basePath?: string;
  capabilities: CapabilityMap;
  maxTtlSeconds: number;
  defaultTtlSeconds: number;
  requirePasskey: boolean;
  /** Active relays that are explicitly allowed to relay this connection. */
  relays: RelayInfo[];
}

export interface RequestItemInput {
  connection: string;
  capability: string;
  ttlSeconds?: number;
}

export interface RequestItem {
  key: string;
  connectionId: string;
  connectionName: string;
  service: string;
  kind: "http" | "postgres";
  capability: string;
  risk: Risk;
  ttlSeconds: number;
  maxTtlSeconds: number;
  requiresPasskey: boolean;
}

export interface Grant {
  itemKey: string;
  connectionId: string;
  version: number;
  capability: string;
  expiresAt: number;
}

export type SessionStatus =
  | "pending"
  | "approved"
  | "denied"
  | "expired"
  | "revoked";

export interface SessionState {
  requestId: string;
  code: string;
  pollTokenHash: string;
  reason: string;
  agentLabel: string;
  requesterIp: string;
  createdAt: number;
  pendingExpiresAt: number;
  deliveryExpiresAt: number;
  deliveryTtlSeconds: number;
  status: SessionStatus;
  items: RequestItem[];
  grants: Grant[];
  approvedBy?: { sub: string; email: string };
  approvedAt?: number;
  deniedBy?: { sub: string; email: string };
  deniedAt?: number;
  revokedAt?: number;
  revokedBy?: string;
  terminalAt?: number;
  deliveryExpired?: boolean;
  tokenHash?: string;
  deliveredAt?: number;
}

export interface PublicSessionState {
  requestId: string;
  code: string;
  reason: string;
  agentLabel: string;
  requesterIp: string;
  createdAt: number;
  pendingExpiresAt: number;
  status: SessionStatus;
  items: RequestItem[];
  approvedBy?: { sub: string; email: string };
  approvedAt?: number;
  /** Latest grant expiry in unix ms once approved. */
  expiresAt?: number;
}

export interface ApproveGrantInput {
  itemKey: string;
  connectionId: string;
  version: number;
  capability: string;
  ttlSeconds: number;
}

export interface ExecutePlan {
  kind: "http";
  connectionId: string;
  url: string;
  method: string;
  /** Headers the proxy always sends (injection header included); values are secret. */
  headers: Record<string, string>;
  /** Caller headers the proxy may forward. */
  allowedRequestHeaders: string[];
  maxBodyBytes: number;
  timeoutMs: number;
}

export interface SqlPlan {
  kind: "postgres";
  connectionId: string;
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  sslMode: PostgresSslMode;
  maxBodyBytes: number;
  timeoutMs: number;
  /** Unix ms when the backing grant expires (present for tunnel-mode plans). */
  expiresAt?: number;
}

export type ExecutionPlan = ExecutePlan | SqlPlan;

export type AuthorizeInput = {
  sessionToken: string;
  connection: string;
  method: string;
  rawPath: string;
  rawQuery: string;
  mode?: "http" | "sql" | "tunnel";
};

export type AuthorizeResult =
  | { allow: true; plan: ExecutionPlan }
  | { allow: false; reason: string };

export type VaultRole = "vault" | "proxy" | "combined";

export interface Identity {
  sub: string;
  email: string;
  name: string;
  /** Milliseconds since epoch when the identity assertion was issued. */
  iat: number;
  source: "access" | "dev";
}

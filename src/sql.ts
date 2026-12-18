import { Client, type QueryResult } from "pg";
import type { SqlPlan } from "./shared/types";
import { sanitizeErrorMessage } from "./shared/headers";

export const SQL_MAX_STATEMENTS = 20;
export const SQL_DEFAULT_MAX_ROWS = 1000;
export const SQL_MAX_MAX_ROWS = 5000;
export const SQL_MAX_RESPONSE_CHARS = 2_000_000;

export class SqlRequestError extends Error {
  constructor(
    public code: string,
    message: string,
    public status = 400,
  ) {
    super(message);
    this.name = "SqlRequestError";
  }
}

export class SqlUpstreamError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SqlUpstreamError";
  }
}

export class SqlExecutionError extends Error {
  public pgCode?: string;
  constructor(message: string, pgCode?: string) {
    super(message);
    this.name = "SqlExecutionError";
    this.pgCode = pgCode;
  }
}

export interface SqlQuery {
  sql: string;
  params: unknown[];
}

export interface SqlResultRow {
  columns: string[];
  rows: Record<string, unknown>[];
  rowCount: number;
  truncated: boolean;
  command: string;
}

export interface ParsedSqlRequest {
  queries: SqlQuery[];
  maxRows: number;
}

export function parseSqlRequest(rawBody: string): ParsedSqlRequest {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    throw new SqlRequestError("invalid_json", "request body must be valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new SqlRequestError("invalid_request", "request body must be a JSON object");
  }
  const input = parsed as Record<string, unknown>;
  const rawQueries: SqlQuery[] = [];
  if (typeof input.sql === "string") {
    rawQueries.push({
      sql: input.sql,
      params: Array.isArray(input.params) ? input.params : [],
    });
  } else if (Array.isArray(input.sql)) {
    for (const statement of input.sql) {
      if (typeof statement !== "string") {
        throw new SqlRequestError("invalid_sql", "sql array entries must be strings");
      }
      rawQueries.push({ sql: statement, params: [] });
    }
  }
  if (Array.isArray(input.statements)) {
    if (rawQueries.length > 0) {
      throw new SqlRequestError("invalid_request", "use either sql or statements, not both");
    }
    for (const statement of input.statements) {
      if (typeof statement !== "string") {
        throw new SqlRequestError("invalid_sql", "statements entries must be strings");
      }
      rawQueries.push({ sql: statement, params: [] });
    }
  }
  if (rawQueries.length === 0) {
    throw new SqlRequestError("invalid_sql", "provide sql (string or string[]) or statements (string[])");
  }
  if (rawQueries.length > SQL_MAX_STATEMENTS) {
    throw new SqlRequestError("too_many_statements", `at most ${SQL_MAX_STATEMENTS} statements per request`);
  }
  for (const query of rawQueries) {
    if (!query.sql || !query.sql.trim()) {
      throw new SqlRequestError("invalid_sql", "SQL statements must not be empty");
    }
  }
  if (input.params !== undefined && !Array.isArray(input.params)) {
    throw new SqlRequestError("invalid_params", "params must be an array");
  }
  const maxRowsRaw = input.maxRows === undefined ? SQL_DEFAULT_MAX_ROWS : Number(input.maxRows);
  if (!Number.isInteger(maxRowsRaw) || maxRowsRaw < 1 || maxRowsRaw > SQL_MAX_MAX_ROWS) {
    throw new SqlRequestError("invalid_max_rows", `maxRows must be between 1 and ${SQL_MAX_MAX_ROWS}`);
  }
  return { queries: rawQueries, maxRows: maxRowsRaw };
}

function queryResults(
  raw: QueryResult | QueryResult[],
  maxRows: number,
  readOnly: boolean,
): SqlResultRow[] {
  const results = Array.isArray(raw) ? raw : [raw];
  return results.map((result) => {
    const rows = (result.rows ?? []) as Record<string, unknown>[];
    const truncated = rows.length > maxRows;
    return {
      columns: (result.fields ?? []).map((field) => field.name),
      rows: truncated ? rows.slice(0, maxRows) : rows,
      rowCount: result.rowCount ?? rows.length,
      truncated,
      command: result.command ?? "",
    };
  });
}

async function runOne(
  client: Client,
  query: SqlQuery,
  maxRows: number,
  readOnly: boolean,
): Promise<SqlResultRow[]> {
  if (readOnly) {
    await client.query("BEGIN TRANSACTION READ ONLY");
    try {
      // queryMode: extended guarantees a single prepared statement, so a
      // read-only request cannot inject COMMIT/SET as a second statement.
      const result = await client.query({
        text: query.sql,
        values: query.params,
        queryMode: "extended",
      } as unknown as Parameters<Client["query"]>[0]);
      return queryResults(result as QueryResult, maxRows, readOnly);
    } finally {
      await client.query("ROLLBACK").catch(() => {});
    }
  }
  const result = await client.query(query.sql, query.params.length > 0 ? query.params : undefined);
  return queryResults(result as QueryResult | QueryResult[], maxRows, readOnly);
}

export async function executeSqlQueries(
  plan: SqlPlan,
  rawBody: string,
): Promise<{ results: SqlResultRow[] }> {
  const parsed = parseSqlRequest(rawBody);
  const client = new Client({
    host: plan.host,
    port: plan.port,
    database: plan.database,
    user: plan.user,
    password: plan.password,
    ssl:
      plan.sslMode === "disable"
        ? false
        : { rejectUnauthorized: plan.sslMode === "verify-full" },
    connectionTimeoutMillis: 5000,
    statement_timeout: plan.timeoutMs,
    query_timeout: plan.timeoutMs,
    application_name: "secret-vault-sql-relay",
    ...(plan.readOnly ? { options: "-c default_transaction_read_only=on" } : {}),
  } as ConstructorParameters<typeof Client>[0]);

  let connected = false;
  try {
    await client.connect();
    connected = true;
  } catch (error) {
    await client.end().catch(() => {});
    throw new SqlUpstreamError(sanitizeErrorMessage(error, [plan.password]));
  }

  try {
    const results: SqlResultRow[] = [];
    for (const query of parsed.queries) {
      try {
        results.push(...(await runOne(client, query, parsed.maxRows, plan.readOnly)));
      } catch (error) {
        if (error instanceof SqlRequestError) throw error;
        const pgError = error as { code?: string; message?: string };
        throw new SqlExecutionError(
          sanitizeErrorMessage(error, [plan.password]),
          typeof pgError.code === "string" ? pgError.code : undefined,
        );
      }
    }
    const response = { results };
    if (JSON.stringify(response).length > SQL_MAX_RESPONSE_CHARS) {
      throw new SqlRequestError(
        "result_too_large",
        "SQL result is too large; add a LIMIT or select fewer columns",
        413,
      );
    }
    return response;
  } finally {
    if (connected) await client.end().catch(() => {});
  }
}

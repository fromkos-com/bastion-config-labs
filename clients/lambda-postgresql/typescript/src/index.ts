/**
 * Lambda handler containing no Bastion Config SDK or delivery logic.
 *
 * rp-sidecar runs during Lambda runtime initialization, writes the mTLS files
 * under /tmp, and then starts the managed Node runtime. Warm invocations reuse
 * the same execution environment and certificate material.
 */
import { existsSync, readFileSync } from "node:fs";
import { checkServerIdentity } from "node:tls";
import { Client } from "pg";

const CERT_DIR = process.env.PG_CERT_DIR ?? "/tmp/bastion-pg/certs";
const CACHE_PATH = process.env.BASTION_CACHE_PATH || "/tmp/bastion-pg/client-bundle.cache";
let invocationCount = 0;

export async function handler(): Promise<unknown> {
  invocationCount += 1;
  const target = parseTarget(required("PG_TARGET"));
  const schema = process.env.PGSCHEMA ?? process.env.PG_SCHEMA ?? "public";
  const client = new Client({
    host: process.env.PGHOST ?? process.env.PG_HOST ?? target.host,
    port: Number(process.env.PGPORT ?? process.env.PG_PORT ?? 5432),
    database: process.env.PGDATABASE ?? process.env.PG_DATABASE ?? "postgres",
    user: process.env.PGUSER ?? target.user,
    ssl: {
      rejectUnauthorized: true,
      ca: readFileSync(`${CERT_DIR}/ca.crt`, "utf8"),
      cert: readFileSync(`${CERT_DIR}/client.crt`, "utf8"),
      key: readFileSync(`${CERT_DIR}/client.key`, "utf8"),
      // node-postgres overwrites ssl.servername with its socket host. Keep full
      // verification bound to PG_TARGET even when routing uses an override.
      checkServerIdentity: (_socketHost, certificate) =>
        checkServerIdentity(target.host, certificate),
    },
  });

  await client.connect();
  try {
    const { rows } = await client.query(
      `select current_user::text as connected_as,
              current_database()::text as database,
              current_schema()::text as current_schema,
              s.ssl, s.version, s.cipher, s.client_dn,
              s.client_serial::text as client_serial
         from pg_stat_ssl s where s.pid = pg_backend_pid()`,
    );
    const { rows: tableRows } = await client.query<{ table_name: string }>(
      `select c.relname::text as table_name
         from pg_catalog.pg_class c
         join pg_catalog.pg_namespace n on n.oid = c.relnamespace
        where n.nspname = $1 and c.relkind in ('r', 'p')
        order by c.relname`,
      [schema],
    );
    const tables = [];
    for (const { table_name } of tableRows) {
      const result = await client.query<{ count: string }>(
        `select count(*)::text as count from ${quoteIdentifier(schema)}.${quoteIdentifier(table_name)}`,
      );
      const count = Number(result.rows[0].count);
      if (!Number.isSafeInteger(count)) {
        throw new Error(`count for ${schema}.${table_name} exceeds JSON's safe integer range`);
      }
      tables.push({ table: table_name, count });
    }
    return {
      ok: true,
      client: "typescript",
      lambda: {
        coldStart: invocationCount === 1,
        invocationInEnvironment: invocationCount,
        sealedCachePresent: existsSync(CACHE_PATH),
      },
      session: rows[0],
      schema,
      tables,
    };
  } finally {
    await client.end();
  }
}

function quoteIdentifier(identifier: string): string {
  return `"${identifier.replaceAll('"', '""')}"`;
}

function parseTarget(target: string): { host: string; user: string } {
  const slash = target.indexOf("/");
  if (slash <= 0 || slash === target.length - 1 || target.indexOf("/", slash + 1) !== -1) {
    throw new Error("PG_TARGET must be <pg_san>/<db_user>");
  }
  return { host: target.slice(0, slash), user: target.slice(slash + 1) };
}

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

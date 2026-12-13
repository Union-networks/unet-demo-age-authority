import { Pool } from "pg";
import { providerDatabaseOptions } from "./provider-database-options.js";
import { requireThat } from "./config.js";
import { eligibleForSyntheticAge18 } from "./age-policy.js";

let pool;
export function database() {
  if (pool) return pool;
  const url = new URL(process.env.UNET_PROVIDER_DATABASE_URL);
  requireThat(url.pathname === "/demo-age-authority" && url.username === "age_runtime"
    && url.hostname.endsWith(".neon.tech") && url.searchParams.get("channel_binding") === "require");
  pool = new Pool({ ...providerDatabaseOptions(url.href), idleTimeoutMillis: 10000 });
  pool.on("error", () => console.warn("age_database_connection_closed"));
  return pool;
}

export async function transaction(pool, run) {
  const db = await pool.connect();
  let discard = false;
  try {
    await db.query("BEGIN");
    await db.query("SET LOCAL lock_timeout='5s'");
    await db.query("SET LOCAL statement_timeout='10s'");
    const value = await run(db);
    await db.query("COMMIT");
    return value;
  } catch (error) {
    try { await db.query("ROLLBACK"); } catch { discard = true; }
    throw error;
  } finally { db.release(discard); }
}

export async function subject(db, account, lock = false) {
  const row = (await db.query(`SELECT a.status, s.reference, s.revision, s.enabled,
    to_char(s.synthetic_birth_date, 'YYYY-MM-DD') AS birthday
    FROM unet_service_accounts_v2 a JOIN age_subjects s ON a.scoped_user_id=s.account_id
    WHERE a.scoped_user_id=$1 ${lock ? "FOR UPDATE OF a,s" : ""}`, [account])).rows[0];
  return { ...row, eligible: row?.status === "active" && row.enabled === true
    && eligibleForSyntheticAge18(row.birthday, new Date()) };
}

export async function queueRevocation(db, id) {
  await db.query("INSERT INTO age_revocations(request_id) VALUES($1) ON CONFLICT DO NOTHING", [id]);
}

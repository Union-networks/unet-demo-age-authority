import {database} from "../src/database.js";
import {sweep} from "../src/worker.js";
try {
  const pool = database();
  try { console.log(await sweep(pool)); } finally { await pool.end(); }
} catch { console.error("Age recovery sweep unavailable"); process.exitCode = 1; }

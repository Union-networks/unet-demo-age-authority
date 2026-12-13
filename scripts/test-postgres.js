// Separate local scratch cluster. Never read a provider URL for the fixture.
import {spawnSync} from "node:child_process";
import {randomBytes} from "node:crypto";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {mkdtempSync,writeFileSync,unlinkSync,rmSync} from "node:fs";
const base = mkdtempSync(join(tmpdir(),"age-fixture-"));
const data = join(base,"pg");
const pg = process.env.PG_BIN || (process.platform==="win32" ? "C:/Program Files/PostgreSQL/18/bin" : "");
const pw = randomBytes(32).toString("hex");
const port = 50100+randomBytes(2).readUInt16BE()%9000;
const file = join(base,"pass");
const env = { ...process.env, PGHOST:"127.0.0.1", PGPORT:String(port), PGUSER:"age_fixture", PGPASSWORD:pw, PGDATABASE:"postgres" };
for(const k of Object.keys(env)) if (/^(UNET_|LEDGER_|DATABASE_URL|VERCEL_|PGSERVICE|PGOPTIONS)/.test(k)) delete env[k];
function run(cmd,args) {
  const result=spawnSync(cmd,args,{windowsHide:true,env,stdio:"inherit"});
  if (result.status !== 0) throw Error("Fixture command failed: "+cmd);
}
let started=false;
try {
  writeFileSync(file,pw+"\n",{flag:"wx",mode:0o600});
  run(join(pg,"initdb"),["-D",data,"-U","age_fixture","--encoding=UTF8","--locale=C","--auth=scram-sha-256","--pwfile="+file]);
  unlinkSync(file);
  run(join(pg,"pg_ctl"),["start","-w","-D",data,"-l",join(base,"server.log"),"-o","-h 127.0.0.1 -p "+port]);
  started=true;
  run(process.execPath,["--test","scripts/postgres.integration.js"]);
} finally {
  if (started) run(join(pg,"pg_ctl"),["stop","-m","fast","-w","-D",data]);
  if (base.startsWith(join(tmpdir(),"age-fixture-"))) rmSync(base,{recursive:true});
}

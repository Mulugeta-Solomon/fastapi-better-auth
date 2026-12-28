import mysql from "mysql2/promise";
import pg from "pg";

// The scheme of DATABASE_URL picks the driver: postgres: for every server in
// harness/docker-compose.yml, mysql: for those in harness/mysql/. Any other scheme throws at
// load, so that container never turns healthy.
const url = process.env.DATABASE_URL;
const scheme = new URL(url).protocol;

// mysql2 writes a date in the process's own zone ("local", its default) or in UTC ("Z"). A value
// it does not know it takes for UTC with only a warning, so anything else throws here.
const TIMEZONES = new Set(["local", "Z"]);
const timezone = process.env.MYSQL_TIMEZONE || "local";
if (!TIMEZONES.has(timezone)) {
  throw new Error(`MYSQL_TIMEZONE must be one of ${[...TIMEZONES].join(", ")}, or unset`);
}

const DRIVERS = {
  "postgres:": () => ({
    pool: new pg.Pool({ connectionString: url }),
    grantRole: 'UPDATE "user" SET role = $1 WHERE email = $2',
  }),
  // The promise pool is the one Better Auth takes. allowPublicKeyRetrieval, because the harness's
  // server is reached without TLS; a real deployment uses TLS instead.
  "mysql:": () => ({
    pool: mysql.createPool({ uri: url, timezone, allowPublicKeyRetrieval: true }),
    grantRole: "UPDATE `user` SET role = ? WHERE email = ?",
  }),
};

if (!Object.hasOwn(DRIVERS, scheme)) {
  throw new Error(`DATABASE_URL must begin with ${Object.keys(DRIVERS).join(" or ")}`);
}

export const { pool, grantRole } = DRIVERS[scheme]();

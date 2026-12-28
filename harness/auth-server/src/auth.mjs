import { betterAuth } from "better-auth";
import { admin, bearer, customSession, jwt } from "better-auth/plugins";
import Redis from "ioredis";
import pg from "pg";

// REDIS_URL switches the harness into the secondary-storage topology, where sessions
// live in Redis (keyed by raw token) and may never reach the Postgres session table.
const redis = process.env.REDIS_URL ? new Redis(process.env.REDIS_URL) : null;

// Both default OFF, so :3100 and :3101 keep the posture every existing test pins.
const requireSignature = ["1", "true", "yes", "on"].includes(
  String(process.env.BEARER_REQUIRE_SIGNATURE ?? "").toLowerCase(),
);

// `enabled: true` is explicit on purpose: upstream defaults it to NODE_ENV === "production",
// and setting NODE_ENV would also flip the cookie prefix to __Secure- over http.
const getSessionMax = Number.parseInt(process.env.RATE_LIMIT_GET_SESSION_MAX ?? "", 10);
const rateLimit = Number.isInteger(getSessionMax) && getSessionMax > 0
  ? { enabled: true, customRules: { "/get-session": { window: 10, max: getSessionMax } } }
  : null;

// The cookie posture (:3104). Each variable sets one upstream `advanced` option, and with none
// set there is no `advanced` key at all, so the other servers keep upstream's defaults. Unset or
// empty leaves an option out. Whitespace only, or a switch that is not one of the words below,
// throws here at load, so that container never turns healthy. A value that parses but is wrong
// is caught by the live test that reads the cookie the server sets.
const SWITCH = new Map([
  ["1", true], ["true", true], ["yes", true], ["on", true],
  ["0", false], ["false", false], ["no", false], ["off", false],
]);

function setting(name) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return undefined;
  if (!raw.trim()) throw new Error(`${name} is set but blank`);
  return raw.trim();
}

function switchSetting(name) {
  const value = setting(name);
  if (value === undefined) return undefined;
  const parsed = SWITCH.get(value.toLowerCase());
  if (parsed === undefined) {
    throw new Error(`${name} must be one of ${[...SWITCH.keys()].join(", ")}`);
  }
  return parsed;
}

// The id-mode servers (:3105, :3106): GENERATE_ID becomes `advanced.database.generateId`, so the
// database generates ids and the migrator types the id columns to match. Unset or empty keeps
// upstream's random text ids. Anything but these exact words throws at load, so a typo cannot
// bring up a text-id server that passes the id-mode tests for the wrong reason.
const ID_MODES = new Set(["serial", "uuid"]);

function idMode(name) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return undefined;
  if (!ID_MODES.has(raw)) {
    throw new Error(`${name} must be one of ${[...ID_MODES].join(", ")}, or unset`);
  }
  return raw;
}

const useSecureCookies = switchSetting("USE_SECURE_COOKIES");
const cookiePrefix = setting("COOKIE_PREFIX");
const crossSubDomainDomain = setting("CROSS_SUBDOMAIN_DOMAIN");
const generateId = idMode("GENERATE_ID");
// The kept-rows server (:3107): each variable sets one upstream `session` option, and with neither
// set there is no `session` key at all, so the other servers keep upstream's defaults.
const storeSessionInDatabase = switchSetting("STORE_SESSION_IN_DATABASE");
const preserveSessionInDatabase = switchSetting("PRESERVE_SESSION_IN_DATABASE");
const session = {
  ...(storeSessionInDatabase !== undefined && { storeSessionInDatabase }),
  ...(preserveSessionInDatabase !== undefined && { preserveSessionInDatabase }),
};
// The custom-session server (:3108): the plugin replaces what `get-session` answers, so it goes
// last. `customised` in a body is how the live lane knows that the plugin wrote it.
const customised = switchSetting("CUSTOM_SESSION")
  ? [customSession(async ({ user, session }) => ({ user, session, customised: true }))]
  : [];
const advanced = {
  ...(useSecureCookies !== undefined && { useSecureCookies }),
  ...(cookiePrefix !== undefined && { cookiePrefix }),
  ...(crossSubDomainDomain !== undefined && {
    crossSubDomainCookies: { enabled: true, domain: crossSubDomainDomain },
  }),
  ...(generateId !== undefined && { database: { generateId } }),
};

// Exported so the seed can promote a user to `admin`: role assignment is a database
// operation upstream, and every admin endpoint is gated on it.
export const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

export const auth = betterAuth({
  baseURL: process.env.BETTER_AUTH_URL ?? "http://localhost:3100",
  secret: process.env.BETTER_AUTH_SECRET,
  database: pool,
  emailAndPassword: { enabled: true },
  // admin() is what puts banned/banReason/banExpires on user and impersonatedBy on
  // session; without it those columns do not exist at all.
  plugins: [jwt(), bearer({ requireSignature }), admin(), ...customised],
  ...(rateLimit && { rateLimit }),
  ...(Object.keys(advanced).length > 0 && { advanced }),
  ...(Object.keys(session).length > 0 && { session }),
  ...(redis && {
    // All five methods the interface declares, identically at 1.7.1 and 1.7.3
    // (@better-auth/core/dist/db/type.d.mts:148-193). EXPIRE ... NX is what makes
    // "the TTL is applied only on creation" true (Redis >= 7.0; every harness backend line
    // runs 7.4 or later).
    secondaryStorage: {
      get: (key) => redis.get(key),
      getAndDelete: (key) => redis.getdel(key),
      increment: async (key, ttl) => {
        const seconds = Number.isInteger(ttl) && ttl > 0 ? ttl : null;
        const chain = redis.multi().incr(key);
        if (seconds !== null) chain.expire(key, seconds, "NX");
        const replies = await chain.exec();
        if (!replies) throw new Error("secondaryStorage.increment: INCR/EXPIRE was aborted");
        for (const [error] of replies) if (error) throw error;
        return replies[0][1];
      },
      set: async (key, value, ttl) => {
        if (ttl) await redis.set(key, value, "EX", ttl);
        else await redis.set(key, value);
      },
      delete: async (key) => {
        await redis.del(key);
      },
    },
  }),
});

import { createHmac, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import bcrypt from "bcryptjs";
import "dotenv/config";
import express from "express";
import { jwtVerify, SignJWT } from "jose";
import pg from "pg";

const { Pool, Client } = pg;
const root = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const port = Number(process.env.PORT ?? process.env.API_PORT ?? 3000);
const trustProxyHops = Number(process.env.TRUST_PROXY_HOPS ?? 1);
const jwtSecret = process.env.JWT_SECRET ?? "";
const jwtKey = new TextEncoder().encode(jwtSecret);
const sessionCookie = "anchat_session";
const sessionMaxAge = 7 * 24 * 60 * 60;
const uuidPattern = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const profileSubscribers = new Map();
const notificationSubscribers = new Map();

if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
if (jwtSecret.length < 32) throw new Error("JWT_SECRET must be at least 32 characters");
if (!Number.isInteger(trustProxyHops) || trustProxyHops < 0) {
  throw new Error("TRUST_PROXY_HOPS must be a non-negative integer");
}

app.set("trust proxy", trustProxyHops);
app.disable("x-powered-by");
app.use(express.json({ limit: "16kb" }));
pool.on("error", (error) => {
  console.error("Unexpected PostgreSQL pool error", error);
});

function responseError(res, status, code, message = code) {
  return res.status(status).json({ error: code, message });
}

function requireJson(req, res, next) {
  if (!req.is("application/json")) return responseError(res, 415, "json_required");
  next();
}

app.use("/api", (req, res, next) => {
  if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) return requireJson(req, res, next);
  next();
});

function readCookie(req, name) {
  const cookies = req.headers.cookie?.split(";") ?? [];
  for (const cookie of cookies) {
    const separator = cookie.indexOf("=");
    if (separator < 0 || cookie.slice(0, separator).trim() !== name) continue;
    return decodeURIComponent(cookie.slice(separator + 1).trim());
  }
  return null;
}

async function getSessionUser(req) {
  const token = readCookie(req, sessionCookie);
  if (!token) return null;
  let payload;
  try {
    ({ payload } = await jwtVerify(token, jwtKey, { algorithms: ["HS256"] }));
  } catch {
    return null;
  }
  if (typeof payload.sub !== "string" || typeof payload.jti !== "string") return null;
  const { rows } = await pool.query(
    `select account.id, account.email, account.username, account.display_name
     from public.api_sessions as session
     join public.app_users as account on account.id = session.user_id
     where session.id = $1
       and session.user_id = $2
       and session.revoked_at is null
       and session.expires_at > now()
     limit 1`,
    [payload.jti, payload.sub],
  );
  return rows[0] ?? null;
}

async function optionalAuth(req, _res, next) {
  req.user = await getSessionUser(req);
  next();
}

async function requireAuth(req, res, next) {
  req.user = await getSessionUser(req);
  if (!req.user) return responseError(res, 401, "authentication_required");
  next();
}

async function createSession(user, res) {
  const sessionId = randomUUID();
  const token = await new SignJWT({})
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(user.id)
    .setJti(sessionId)
    .setIssuedAt()
    .setExpirationTime("7d")
    .sign(jwtKey);
  await pool.query(
    `insert into public.api_sessions (id, user_id, expires_at)
     values ($1, $2, now() + interval '7 days')`,
    [sessionId, user.id],
  );
  res.cookie(sessionCookie, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: sessionMaxAge * 1000,
  });
}

async function clearSession(req, res) {
  const token = readCookie(req, sessionCookie);
  let payload = null;
  if (token) {
    try {
      ({ payload } = await jwtVerify(token, jwtKey, { algorithms: ["HS256"] }));
    } catch {
      payload = null;
    }
  }
  if (typeof payload?.jti === "string" && typeof payload.sub === "string") {
    await pool.query(
      `update public.api_sessions
       set revoked_at = coalesce(revoked_at, now())
       where id = $1 and user_id = $2`,
      [payload.jti, payload.sub],
    );
  }
  res.clearCookie(sessionCookie, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
  });
}

function normalizeIdentifier(identifier) {
  return typeof identifier === "string" ? identifier.trim().toLowerCase() : "";
}

function validatePassword(password) {
  return typeof password === "string" && password.length >= 8 && password.length <= 128;
}

function getClientIp(req) {
  return req.ip || req.socket.remoteAddress || "unknown";
}

async function allowRequest(req, action, limit, window) {
  const ipHash = createHmac("sha256", jwtSecret)
    .update(`${action}:${getClientIp(req)}`)
    .digest("hex");
  const keyHash = `${action}:${ipHash}`;
  const result = await pool.query(
    "select public.consume_api_rate_limit($1, $2::interval) as count",
    [keyHash, window],
  );
  return Number(result.rows[0].count) <= limit;
}

function requireUuid(value) {
  return typeof value === "string" && uuidPattern.test(value);
}

function requireText(value, min, max) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  return text.length >= min && text.length <= max ? text : null;
}

function profileFromRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    handle: row.handle,
    display_name: row.display_name,
    public_id: row.public_id,
  };
}

function questionFromRow(row, viewerId, isOwner) {
  const ownsQuestion = Boolean(viewerId && row.asker_user_id === viewerId);
  return {
    id: row.id,
    target_profile_id: row.target_profile_id,
    asker_profile_id: row.asker_profile_id,
    body: row.body,
    created_at: row.created_at,
    can_manage_question: ownsQuestion,
    can_delete_question: ownsQuestion && !row.answer_id,
    asker: isOwner && row.asker_handle
      ? { handle: row.asker_handle, display_name: row.asker_display_name }
      : null,
    answer: row.answer_id
      ? {
          body: row.answer_body,
          created_at: row.answer_created_at,
          updated_at: row.answer_updated_at,
        }
      : null,
  };
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;",
  })[character]);
}

async function sendQuestionNotificationEmails(questionId) {
  const apiKey = process.env.RESEND_API_KEY;
  const emailFrom = process.env.EMAIL_FROM;
  const appUrl = process.env.APP_URL;
  if (!apiKey || !emailFrom || !appUrl) return;

  const appBaseUrl = new URL(appUrl);
  if (!["https:", "http:"].includes(appBaseUrl.protocol)) {
    throw new Error("APP_URL must use HTTP or HTTPS");
  }

  const { rows: claimed } = await pool.query(
    `update public.notifications
     set email_status = 'sending', email_started_at = now()
     where question_id = $1
       and (
         email_status = 'pending'
         or (email_status = 'sending' and email_started_at < now() - interval '5 minutes')
       )
     returning id, recipient_id, kind`,
    [questionId],
  );
  if (!claimed.length) return;

  const { rows: contextRows } = await pool.query(
    `select question.body as question_body, profile.display_name, profile.public_id,
            answer.body as answer_body
     from public.questions as question
     join public.profiles as profile on profile.id = question.target_profile_id
     left join public.answers as answer on answer.question_id = question.id
     where question.id = $1`,
    [questionId],
  );
  const context = contextRows[0];
  if (!context) {
    await pool.query(
      `update public.notifications
       set email_status = 'failed', email_started_at = null
       where id = any($1::uuid[])`,
      [claimed.map((item) => item.id)],
    );
    return;
  }

  const profileUrl = new URL("/", appBaseUrl);
  profileUrl.searchParams.set("to", context.public_id);
  profileUrl.hash = "questions";
  const failures = [];

  for (const notification of claimed) {
    try {
      const { rows } = await pool.query(
        "select email from public.app_users where id = $1",
        [notification.recipient_id],
      );
      const recipient = rows[0]?.email;
      if (!recipient || (notification.kind === "answer" && !context.answer_body)) {
        failures.push(notification.id);
        continue;
      }

      const isQuestion = notification.kind === "new_question";
      const title = isQuestion ? "You received a new question" : "Your question received a reply";
      const subject = isQuestion
        ? `A new question for ${context.display_name.replace(/[\r\n]+/g, " ").slice(0, 100)}`
        : "Your question received a reply";
      const content = isQuestion
        ? `<p style="white-space:pre-wrap">${escapeHtml(context.question_body)}</p>`
        : `<p><strong>Your question</strong></p><p style="white-space:pre-wrap">${escapeHtml(context.question_body)}</p><p><strong>Reply</strong></p><p style="white-space:pre-wrap">${escapeHtml(context.answer_body)}</p>`;
      const html = `<div style="font-family:Arial,sans-serif;max-width:560px;margin:0 auto;padding:24px;color:#252a23"><p style="color:#8c806f;font-size:12px">anChat</p><h1 style="font-size:22px">${title}</h1><p>For <strong>${escapeHtml(context.display_name)}</strong></p>${content}<p style="margin-top:24px"><a href="${escapeHtml(profileUrl.toString())}" style="display:inline-block;padding:12px 18px;border-radius:6px;background:#252a23;color:#fff;text-decoration:none">Open profile</a></p></div>`;
      const text = isQuestion
        ? `${title}\n\n${context.question_body}\n\nOpen profile: ${profileUrl}`
        : `${title}\n\nYour question:\n${context.question_body}\n\nReply:\n${context.answer_body}\n\nOpen profile: ${profileUrl}`;
      const result = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ from: emailFrom, to: [recipient], subject, html, text }),
        signal: AbortSignal.timeout(10000),
      });
      if (!result.ok) {
        console.error("Resend rejected notification email", result.status);
        failures.push(notification.id);
        continue;
      }
      await pool.query(
        `update public.notifications
         set email_status = 'sent', email_started_at = null, email_sent_at = now()
         where id = $1`,
        [notification.id],
      );
    } catch (error) {
      console.error("Could not send notification email", error);
      failures.push(notification.id);
    }
  }

  if (failures.length) {
    await pool.query(
      `update public.notifications
       set email_status = 'failed', email_started_at = null
       where id = any($1::uuid[])`,
      [failures],
    );
  }
}

async function dispatchQuestionNotificationEmails(req, questionId) {
  if (!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM || !process.env.APP_URL) return;
  if (!(await allowRequest(req, "notification_email", 10, "10 minutes"))) return;
  await sendQuestionNotificationEmails(questionId);
}

app.get("/api/health", async (_req, res) => {
  await pool.query("select 1");
  res.json({ ok: true });
});

app.post("/api/auth/check", async (req, res) => {
  const identifier = normalizeIdentifier(req.body?.identifier);
  if (!identifier || identifier.length > 254) return responseError(res, 400, "invalid_identifier");
  if (!(await allowRequest(req, "auth", 10, "10 minutes"))) {
    return responseError(res, 429, "too_many_attempts");
  }
  const column = identifier.includes("@") ? "email" : "username";
  const { rows } = await pool.query(
    `select 1 from public.app_users where lower(${column}) = $1 limit 1`,
    [identifier],
  );
  res.json({ exists: rows.length > 0 });
});

app.post("/api/auth/register", async (req, res) => {
  const email = normalizeIdentifier(req.body?.email);
  const username = normalizeIdentifier(req.body?.username);
  const displayName = requireText(req.body?.display_name, 2, 40);
  const password = req.body?.password;
  if (
    !email || email.length > 254 || !emailPattern.test(email)
    || !/^(?!everyone$)[a-z0-9_]{3,24}$/.test(username)
    || !displayName || !validatePassword(password)
  ) return responseError(res, 400, "invalid_account_details");
  if (!(await allowRequest(req, "auth", 10, "10 minutes"))) {
    return responseError(res, 429, "too_many_attempts");
  }

  const passwordHash = await bcrypt.hash(password, 12);
  try {
    const { rows } = await pool.query(
      `insert into public.app_users (email, username, display_name, password_hash)
       values ($1, $2, $3, $4)
       returning id, email, username, display_name`,
      [email, username, displayName, passwordHash],
    );
    const user = rows[0];
    await createSession(user, res);
    res.status(201).json({ user });
  } catch (error) {
    if (error?.code === "23505") {
      if (error.constraint === "app_users_email_lower_key") return responseError(res, 409, "duplicate_email");
      if (error.constraint === "app_users_username_lower_key") return responseError(res, 409, "duplicate_handle");
    }
    throw error;
  }
});

app.post("/api/auth/login", async (req, res) => {
  const identifier = normalizeIdentifier(req.body?.identifier);
  const password = req.body?.password;
  if (!identifier || identifier.length > 254 || !validatePassword(password)) {
    return responseError(res, 401, "invalid_credentials");
  }
  if (!(await allowRequest(req, "auth", 10, "10 minutes"))) {
    return responseError(res, 429, "too_many_attempts");
  }
  const column = identifier.includes("@") ? "email" : "username";
  const { rows } = await pool.query(
    `select id, email, username, display_name, password_hash
     from public.app_users where lower(${column}) = $1 limit 1`,
    [identifier],
  );
  const user = rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return responseError(res, 401, "invalid_credentials");
  }
  const { password_hash: _passwordHash, ...sessionUser } = user;
  await createSession(sessionUser, res);
  res.json({ user: sessionUser });
});

app.post("/api/auth/logout", async (req, res) => {
  await clearSession(req, res);
  res.status(204).end();
});

app.get("/api/me", optionalAuth, async (req, res) => {
  if (!req.user) return res.json({ user: null, profile: null });
  const { rows } = await pool.query(
    `select id, handle, display_name, public_id
     from public.profiles where owner_id = $1 limit 1`,
    [req.user.id],
  );
  res.json({ user: req.user, profile: profileFromRow(rows[0]) });
});

app.get("/api/feed", async (_req, res) => {
  const { rows } = await pool.query(
    `select id, target_profile_id, body, created_at
     from public.questions
     where target_profile_id is null
     order by created_at desc
     limit 50`,
  );
  res.json({ questions: rows });
});

app.get("/api/profiles/mine", requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    `select id, handle, display_name, public_id
     from public.profiles where owner_id = $1 limit 1`,
    [req.user.id],
  );
  res.json({ profile: profileFromRow(rows[0]) });
});

app.post("/api/profiles", requireAuth, async (req, res) => {
  const handle = normalizeIdentifier(req.body?.handle);
  const displayName = requireText(req.body?.display_name, 2, 40);
  if (!/^(?!everyone$)[a-z0-9_]{3,24}$/.test(handle) || !displayName) {
    return responseError(res, 400, "invalid_profile");
  }
  try {
    const { rows } = await pool.query(
      `insert into public.profiles (owner_id, handle, display_name)
       values ($1, $2, $3)
       returning id, handle, display_name, public_id`,
      [req.user.id, handle, displayName],
    );
    res.status(201).json({ profile: profileFromRow(rows[0]) });
  } catch (error) {
    if (error?.code === "23505" && error.constraint === "profiles_owner_id_key") {
      return responseError(res, 409, "duplicate_profile");
    }
    if (error?.code === "23505") return responseError(res, 409, "duplicate_handle");
    throw error;
  }
});

app.get("/api/profiles/:publicId", optionalAuth, async (req, res) => {
  if (!requireUuid(req.params.publicId)) return responseError(res, 400, "invalid_profile_id");
  const { rows: profileRows } = await pool.query(
    `select id, owner_id, public_id, handle, display_name
     from public.profiles where public_id = $1 limit 1`,
    [req.params.publicId],
  );
  const profile = profileRows[0];
  if (!profile) return responseError(res, 404, "profile_not_found");

  const isOwner = req.user?.id === profile.owner_id;
  const { rows: questionRows } = await pool.query(
    `select question.id, question.target_profile_id, question.asker_profile_id,
            question.asker_user_id, question.body, question.created_at,
            asker.handle as asker_handle, asker.display_name as asker_display_name,
            answer.id as answer_id, answer.body as answer_body,
            answer.created_at as answer_created_at, answer.updated_at as answer_updated_at
     from public.questions as question
     left join public.profiles as asker on asker.id = question.asker_profile_id
     left join public.answers as answer on answer.question_id = question.id
     where question.target_profile_id = $1
       and (
         $2::boolean
         or question.asker_user_id = $3
         or answer.id is not null
       )
     order by question.created_at desc
     limit 50`,
    [profile.id, isOwner, req.user?.id ?? null],
  );
  res.json({
    profile: profileFromRow(profile),
    questions: questionRows.map((row) => questionFromRow(row, req.user?.id, isOwner)),
  });
});

app.post("/api/questions", optionalAuth, async (req, res) => {
  const targetProfileId = req.body?.target_profile_id;
  const askerProfileId = req.body?.asker_profile_id ?? null;
  const body = requireText(req.body?.body, 3, 500);
  if (!requireUuid(targetProfileId) || !body || (askerProfileId !== null && !requireUuid(askerProfileId))) {
    return responseError(res, 400, "invalid_question");
  }
  if (askerProfileId && !req.user) return responseError(res, 403, "cannot_disclose_profile");
  if (!(await allowRequest(req, "questions", 20, "10 minutes"))) {
    return responseError(res, 429, "too_many_attempts");
  }
  if (askerProfileId) {
    const { rows } = await pool.query(
      "select 1 from public.profiles where id = $1 and owner_id = $2",
      [askerProfileId, req.user.id],
    );
    if (!rows.length) return responseError(res, 403, "cannot_disclose_profile");
  }
  const { rows } = await pool.query(
    `insert into public.questions (target_profile_id, asker_profile_id, asker_user_id, body)
     values ($1, $2, $3, $4)
     returning id`,
    [targetProfileId, askerProfileId, req.user?.id ?? null, body],
  );
  res.status(201).json({ id: rows[0].id });
  void dispatchQuestionNotificationEmails(req, rows[0].id).catch((error) => {
    console.error("Question notification email delivery failed", error);
  });
});

app.post("/api/questions/:questionId/answer", requireAuth, async (req, res) => {
  const questionId = req.params.questionId;
  const body = requireText(req.body?.body, 1, 2000);
  if (!requireUuid(questionId) || !body) return responseError(res, 400, "invalid_answer");
  const { rows } = await pool.query(
    `insert into public.answers (question_id, body)
     select question.id, $2
     from public.questions as question
     join public.profiles as profile on profile.id = question.target_profile_id
     where question.id = $1 and profile.owner_id = $3
     on conflict (question_id) do update
       set body = excluded.body, updated_at = now()
     returning id`,
    [questionId, body, req.user.id],
  );
  if (!rows.length) return responseError(res, 403, "answer_not_allowed");
  res.json({ ok: true });
  void dispatchQuestionNotificationEmails(req, questionId).catch((error) => {
    console.error("Answer notification email delivery failed", error);
  });
});

app.delete("/api/questions/:questionId/answer", requireAuth, async (req, res) => {
  const questionId = req.params.questionId;
  if (!requireUuid(questionId)) return responseError(res, 400, "invalid_question_id");
  const { rows } = await pool.query(
    `delete from public.answers as answer
     using public.questions as question, public.profiles as profile
     where answer.question_id = $1
       and question.id = answer.question_id
       and profile.id = question.target_profile_id
       and profile.owner_id = $2
     returning answer.id`,
    [questionId, req.user.id],
  );
  if (!rows.length) return responseError(res, 403, "delete_not_allowed");
  await pool.query(
    "delete from public.notifications where question_id = $1 and kind = 'answer'",
    [questionId],
  );
  res.status(204).end();
});

app.put("/api/questions/:questionId", requireAuth, async (req, res) => {
  const questionId = req.params.questionId;
  const body = requireText(req.body?.body, 3, 500);
  if (!requireUuid(questionId) || !body) return responseError(res, 400, "invalid_question");
  const { rows } = await pool.query(
    `update public.questions
     set body = $3
     where id = $1 and asker_user_id = $2
     returning id`,
    [questionId, req.user.id, body],
  );
  if (!rows.length) return responseError(res, 403, "update_not_allowed");
  res.json({ ok: true });
});

app.delete("/api/questions/:questionId", requireAuth, async (req, res) => {
  const questionId = req.params.questionId;
  if (!requireUuid(questionId)) return responseError(res, 400, "invalid_question_id");
  const { rows } = await pool.query(
    `delete from public.questions as question
     where question.id = $1
       and question.asker_user_id = $2
       and not exists (
         select 1 from public.answers where question_id = question.id
       )
     returning question.id`,
    [questionId, req.user.id],
  );
  if (!rows.length) return responseError(res, 403, "delete_not_allowed");
  res.status(204).end();
});

app.get("/api/notifications", requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    `select notification.id, notification.kind, question.id as question_id,
            question.body as question_body, answer.body as answer_body,
            profile.display_name as profile_display_name,
            profile.public_id as profile_public_id,
            notification.created_at, notification.read_at
     from public.notifications as notification
     join public.questions as question on question.id = notification.question_id
     join public.profiles as profile on profile.id = question.target_profile_id
     left join public.answers as answer on answer.question_id = question.id
     where notification.recipient_id = $1
     order by notification.created_at desc
     limit 30`,
    [req.user.id],
  );
  res.json({ notifications: rows });
});

app.post("/api/notifications/:notificationId/read", requireAuth, async (req, res) => {
  const notificationId = req.params.notificationId;
  if (!requireUuid(notificationId)) return responseError(res, 400, "invalid_notification_id");
  const { rows } = await pool.query(
    `update public.notifications
     set read_at = coalesce(read_at, now())
     where id = $1 and recipient_id = $2
     returning id`,
    [notificationId, req.user.id],
  );
  if (!rows.length) return responseError(res, 404, "notification_not_found");
  res.json({ ok: true });
});

function addSubscriber(map, key, res) {
  const subscribers = map.get(key) ?? new Set();
  subscribers.add(res);
  map.set(key, subscribers);
  return () => {
    subscribers.delete(res);
    if (!subscribers.size) map.delete(key);
  };
}

function streamEvents(req, res, channelType, key) {
  res.status(200);
  res.set({
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  });
  res.flushHeaders();
  res.write("event: connected\ndata: {}\n\n");
  const subscribers = channelType === "profile" ? profileSubscribers : notificationSubscribers;
  const removeSubscriber = addSubscriber(subscribers, key, res);
  const heartbeat = setInterval(() => res.write(": keep-alive\n\n"), 25000);
  req.on("close", () => {
    clearInterval(heartbeat);
    removeSubscriber();
  });
}

app.get("/api/events/profile/:publicId", (req, res) => {
  if (!requireUuid(req.params.publicId)) return responseError(res, 400, "invalid_profile_id");
  streamEvents(req, res, "profile", req.params.publicId);
});

app.get("/api/events/notifications", requireAuth, (req, res) => {
  streamEvents(req, res, "notification", req.user.id);
});

async function listenForDatabaseEvents() {
  const listener = new Client({ connectionString: process.env.DATABASE_URL });
  let reconnectScheduled = false;
  const scheduleReconnect = (error) => {
    if (reconnectScheduled) return;
    reconnectScheduled = true;
    console.error("PostgreSQL realtime listener disconnected", error);
    void listener.end().catch((endError) => {
      console.error("Could not close PostgreSQL realtime listener", endError);
    });
    setTimeout(() => void listenForDatabaseEvents(), 5000).unref();
  };
  listener.on("notification", (message) => {
    if (!message.payload) return;
    let event;
    try {
      event = JSON.parse(message.payload);
    } catch (error) {
      console.error("Invalid PostgreSQL notification payload", error);
      return;
    }
    const subscribers = event.type === "profile_updated"
      ? profileSubscribers.get(event.profile_id)
      : event.type === "notification"
        ? notificationSubscribers.get(event.user_id)
        : null;
    if (!subscribers) return;
    const messageName = event.type === "profile_updated" ? "profile_updated" : "notification";
    for (const response of subscribers) {
      response.write(`event: ${messageName}\ndata: {}\n\n`);
    }
  });
  listener.once("error", scheduleReconnect);
  listener.once("end", () => scheduleReconnect(new Error("PostgreSQL realtime listener ended")));

  try {
    await listener.connect();
    await listener.query("listen app_events");
  } catch (error) {
    scheduleReconnect(error);
  }
}

app.use("/api", (error, _req, res, _next) => {
  if (error?.type === "entity.parse.failed") return responseError(res, 400, "invalid_json");
  if (error?.type === "entity.too.large") return responseError(res, 413, "request_too_large");
  console.error("API request failed", error);
  responseError(res, 500, "server_error");
});

const distDirectory = path.resolve(root, "../dist");
app.use(express.static(distDirectory, { index: false }));
app.use(async (req, res, next) => {
  if (req.method !== "GET" || req.path.startsWith("/api/")) return next();
  try {
    const indexPath = path.join(distDirectory, "index.html");
    await readFile(indexPath);
    res.sendFile(indexPath);
  } catch {
    res.status(404).send("Application build not found. Run npm run build first.");
  }
});

const server = app.listen(port, () => {
  console.log(`AnChat server listening on port ${port}`);
  void listenForDatabaseEvents();
});

async function shutdown() {
  server.close();
  await pool.end();
  process.exit(0);
}

process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());

import "dotenv/config";
import express from "express";
import helmet from "helmet";
import { createClient } from "@supabase/supabase-js";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const requiredEnv = ["SUPABASE_URL", "SUPABASE_ANON_KEY", "SUPABASE_SERVICE_ROLE_KEY"];
const missingEnv = requiredEnv.filter((key) => !process.env[key]);
if (missingEnv.length) {
  throw new Error(`Missing required environment variables: ${missingEnv.join(", ")}`);
}

const supabaseUrl = process.env.SUPABASE_URL;
const authClient = createClient(supabaseUrl, process.env.SUPABASE_ANON_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});
const database = createClient(supabaseUrl, process.env.SUPABASE_SERVICE_ROLE_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});
const app = express();
const port = Number(process.env.PORT || 3000);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, "..");
const publicRoot = path.join(projectRoot, "public");
const recordTypes = new Set(["bookings", "progress", "messages", "complaints", "notifications"]);
const realtimeClients = new Set();

app.disable("x-powered-by");
app.use(helmet({
  crossOriginResourcePolicy: { policy: "cross-origin" },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
      imgSrc: ["'self'", "data:", "https:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: process.env.NODE_ENV === "production" ? [] : null,
    },
  },
}));
app.use(express.json({ limit: "4mb" }));

function sendError(res, status, message) {
  return res.status(status).json({ error: message });
}

function authErrorMessage(error, fallback) {
  const code = String(error?.code || "").toLowerCase();
  const detail = String(error?.message || "").toLowerCase();
  console.error("Supabase authentication operation failed:", {
    code: error?.code || "",
    status: error?.status || 0,
  });
  if (/email_exists|user_already_exists|already registered|already exists/.test(`${code} ${detail}`)) {
    return "Este endereço de email já está registado.";
  }
  if (/weak_password|password.*(short|weak|characters|length)/.test(`${code} ${detail}`)) {
    return "A palavra-passe não cumpre os requisitos mínimos.";
  }
  if (/invalid_email|email.*invalid/.test(`${code} ${detail}`)) {
    return "O endereço de email não é válido.";
  }
  if (/rate.?limit|too many requests/.test(`${code} ${detail}`)) {
    return "Foram feitas demasiadas tentativas. Aguarda alguns minutos e tenta novamente.";
  }
  return fallback;
}

async function authenticate(req, res, next) {
  const authorization = req.get("authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (!token) return sendError(res, 401, "É necessário iniciar sessão.");

  const { data: authData, error: authError } = await database.auth.getUser(token);
  if (authError || !authData.user) return sendError(res, 401, "A sessão é inválida ou expirou. Inicia sessão novamente.");

  const { data: profile, error: profileError } = await database
    .from("profiles")
    .select("id, email, name, phone, role, policy_accepted, rules_seen, onboarded, share_progress, blocked_at, block_reason, blocked_by, created_at")
    .eq("id", authData.user.id)
    .single();
  if (profileError) return sendError(res, 500, "Não foi possível carregar o perfil da conta.");

  req.account = { authUser: authData.user, profile, token };
  return next();
}

function requireAdmin(req, res, next) {
  if (!["admin", "superadmin"].includes(req.account.profile.role)) {
    return sendError(res, 403, "Esta ação requer permissões de administrador.");
  }
  return next();
}

function requireSuperAdmin(req, res, next) {
  if (req.account.profile.role !== "superadmin") {
    return sendError(res, 403, "Esta ação requer permissões de superadministrador.");
  }
  return next();
}

function blockedAccountMessage(reason = "") {
  const reasonDetail = reason ? ` Motivo do bloqueio: ${reason}.` : "";
  return `Não tens permissão para realizar esta ação porque a tua conta foi bloqueada por um administrador.${reasonDetail} Contacta-nos através do suporte.`;
}

function requireClient(req, res, next) {
  if (req.account.profile.role !== "client") {
    return sendError(res, 403, "Esta ação está disponível apenas para clientes.");
  }
  if (req.account.profile.blocked_at) {
    return sendError(res, 403, blockedAccountMessage(req.account.profile.block_reason));
  }
  return next();
}

function isUuid(value) {
  return typeof value === "string"
    && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function publicProfile(authUser, profile) {
  return {
    id: profile.id,
    email: authUser.email,
    name: profile.name,
    phone: profile.phone || "",
    role: profile.role,
    policyAccepted: profile.policy_accepted,
    rulesSeen: profile.rules_seen,
    onboarded: profile.onboarded,
    shareProgress: profile.share_progress,
    isBlocked: Boolean(profile.blocked_at),
    blockedAt: profile.blocked_at || null,
    blockReason: profile.block_reason || "",
    created: profile.created_at,
  };
}

function broadcastDatabaseChange(table, change) {
  const record = change.new || change.old || {};
  const update = { table, operation: change.eventType };
  if (table === "profiles") update.ownerId = record.id;
  if (table === "member_records") {
    update.ownerId = record.owner_id;
    update.recordType = record.record_type;
  }
  if (table === "direct_messages") {
    update.senderId = record.sender_id;
    update.recipientId = record.recipient_id;
  }

  for (const client of realtimeClients) {
    const admin = ["admin", "superadmin"].includes(client.role);
    const relevant = table === "profiles"
      ? admin || update.ownerId === client.userId
      : table === "member_records"
        ? admin || update.ownerId === client.userId
        : update.senderId === client.userId || update.recipientId === client.userId;
    if (!relevant) continue;
    if (client.response.destroyed || client.response.writableEnded) {
      realtimeClients.delete(client);
      continue;
    }
    client.response.write(`event: update\ndata: ${JSON.stringify(update)}\n\n`);
  }
}

database
  .channel("pulso-fitness-live-updates")
  .on("postgres_changes", { event: "*", schema: "public", table: "profiles" },
    (change) => broadcastDatabaseChange("profiles", change))
  .on("postgres_changes", { event: "*", schema: "public", table: "member_records" },
    (change) => broadcastDatabaseChange("member_records", change))
  .on("postgres_changes", { event: "*", schema: "public", table: "direct_messages" },
    (change) => broadcastDatabaseChange("direct_messages", change))
  .subscribe((status, error) => {
    if (status === "SUBSCRIBED") {
      console.log("Supabase realtime subscriptions active.");
    } else if (status === "CHANNEL_ERROR" || status === "TIMED_OUT") {
      console.error("Supabase realtime subscription failed:", error?.message || status);
    }
  });

app.get("/api/health", (_req, res) => res.json({ ok: true }));

app.get("/api/events", authenticate, (req, res) => {
  res.set({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  });
  res.flushHeaders();
  res.write("retry: 5000\n\n");
  req.socket.setTimeout(0);

  const client = {
    userId: req.account.profile.id,
    role: req.account.profile.role,
    response: res,
  };
  realtimeClients.add(client);
  const heartbeat = setInterval(() => {
    if (!res.destroyed && !res.writableEnded) res.write(": keep-alive\n\n");
  }, 20000);
  res.on("close", () => {
    clearInterval(heartbeat);
    realtimeClients.delete(client);
  });
});

app.post("/api/auth/register", async (req, res) => {
  const { name, phone, email, password } = req.body || {};
  if (![name, phone, email, password].every((value) => typeof value === "string" && value.trim())) {
    return sendError(res, 400, "Preenche o nome, telefone, email e palavra-passe.");
  }
  if (name.trim().length < 3 || password.length < 8) {
    return sendError(res, 400, "O nome deve ter pelo menos 3 caracteres e a palavra-passe pelo menos 8.");
  }

  const { data, error } = await authClient.auth.signUp({
    email: email.trim().toLowerCase(),
    password,
    options: { data: { name: name.trim(), phone: phone.trim() } },
  });
  if (error) return sendError(res, 400, authErrorMessage(error, "Não foi possível criar a conta. Verifica os dados e tenta novamente."));
  if (!data.user) return sendError(res, 500, "O registo da conta não devolveu os dados do utilizador.");
  if (!data.session) {
    return res.status(202).json({ confirmationRequired: true });
  }

  const { data: profile, error: profileError } = await database
    .from("profiles")
    .select("id, email, name, phone, role, policy_accepted, rules_seen, onboarded, share_progress, blocked_at, block_reason, blocked_by, created_at")
    .eq("id", data.user.id)
    .single();
  if (profileError) return sendError(res, 500, "A conta foi criada, mas não foi possível carregar o perfil.");
  return res.status(201).json({
    user: publicProfile(data.user, profile),
    accessToken: data.session.access_token,
    refreshToken: data.session.refresh_token,
  });
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (typeof email !== "string" || typeof password !== "string") {
    return sendError(res, 400, "Indica o email e a palavra-passe.");
  }
  const { data, error } = await authClient.auth.signInWithPassword({
    email: email.trim().toLowerCase(),
    password,
  });
  if (error || !data.session || !data.user) return sendError(res, 401, "Email ou palavra-passe incorretos.");

  const { data: profile, error: profileError } = await database
    .from("profiles")
    .select("id, email, name, phone, role, policy_accepted, rules_seen, onboarded, share_progress, blocked_at, block_reason, blocked_by, created_at")
    .eq("id", data.user.id)
    .single();
  if (profileError) {
    console.error("Falha ao carregar o perfil durante o início de sessão:", {
      code: profileError.code,
      message: profileError.message,
      details: profileError.details,
      hint: profileError.hint,
    });
    return sendError(res, 500, "Não foi possível carregar o perfil da conta.");
  }
  return res.json({
    user: publicProfile(data.user, profile),
    accessToken: data.session.access_token,
    refreshToken: data.session.refresh_token,
  });
});

app.post("/api/auth/refresh", async (req, res) => {
  const { refreshToken } = req.body || {};
  if (typeof refreshToken !== "string" || !refreshToken) {
    return sendError(res, 400, "É necessário enviar o token de renovação da sessão.");
  }
  const { data, error } = await authClient.auth.refreshSession({ refresh_token: refreshToken });
  if (error || !data.session || !data.user) return sendError(res, 401, "A sessão expirou. Inicia sessão novamente.");
  const { data: profile, error: profileError } = await database
    .from("profiles")
    .select("id, email, name, phone, role, policy_accepted, rules_seen, onboarded, share_progress, blocked_at, block_reason, blocked_by, created_at")
    .eq("id", data.user.id)
    .single();
  if (profileError) return sendError(res, 500, "Não foi possível carregar o perfil da conta.");
  return res.json({
    user: publicProfile(data.user, profile),
    accessToken: data.session.access_token,
    refreshToken: data.session.refresh_token,
  });
});

app.get("/api/auth/me", authenticate, (req, res) => {
  res.json({ user: publicProfile(req.account.authUser, req.account.profile) });
});

app.post("/api/auth/logout", authenticate, async (req, res) => {
  const { error } = await database.auth.admin.signOut(req.account.token, "local");
  if (error) {
    console.error("Falha ao revogar a sessão:", error.message);
    return sendError(res, 502, "Não foi possível terminar a sessão no servidor.");
  }
  return res.json({ ok: true });
});

app.patch("/api/auth/profile", authenticate, async (req, res) => {
  const updates = {};
  if (typeof req.body?.policyAccepted === "boolean") updates.policy_accepted = req.body.policyAccepted;
  if (req.body?.rulesSeen === true) {
    updates.rules_seen = true;
    updates.policy_accepted = true;
  }
  if (typeof req.body?.onboarded === "boolean") updates.onboarded = req.body.onboarded;
  if (typeof req.body?.shareProgress === "boolean") updates.share_progress = req.body.shareProgress;
  if (typeof req.body?.name === "string" && req.body.name.trim()) updates.name = req.body.name.trim();
  if (typeof req.body?.phone === "string") updates.phone = req.body.phone.trim();
  if (!Object.keys(updates).length) return sendError(res, 400, "Não foram fornecidos dados de perfil válidos para atualizar.");

  const { data: profile, error } = await database
    .from("profiles")
    .update(updates)
    .eq("id", req.account.profile.id)
    .select("id, email, name, phone, role, policy_accepted, rules_seen, onboarded, share_progress, blocked_at, block_reason, blocked_by, created_at")
    .single();
  if (error) return sendError(res, 500, "Não foi possível atualizar o perfil da conta.");
  return res.json({ user: publicProfile(req.account.authUser, profile) });
});

app.get("/api/content", async (_req, res) => {
  const { data, error } = await database
    .from("gym_content")
    .select("data, updated_at")
    .eq("id", 1)
    .maybeSingle();
  if (error) return sendError(res, 500, "Não foi possível carregar o conteúdo do ginásio.");
  return res.json(data || { data: null, updated_at: null });
});

app.put("/api/content", authenticate, requireAdmin, async (req, res) => {
  if (!req.body?.data || typeof req.body.data !== "object" || Array.isArray(req.body.data)) {
    return sendError(res, 400, "O conteúdo deve ser um objeto JSON válido.");
  }
  const { data, error } = await database
    .from("gym_content")
    .upsert({ id: 1, data: req.body.data, updated_by: req.account.profile.id })
    .select("data, updated_at")
    .single();
  if (error) return sendError(res, 500, "Não foi possível guardar o conteúdo do ginásio.");
  return res.json(data);
});

app.get("/api/admin/profiles", authenticate, requireAdmin, async (_req, res) => {
  const { data, error } = await database
    .from("profiles")
    .select("id, email, name, phone, role, policy_accepted, rules_seen, onboarded, share_progress, blocked_at, block_reason, blocked_by, created_at")
    .order("created_at", { ascending: false });
  if (error) return sendError(res, 500, "Não foi possível carregar os perfis das contas.");
  return res.json({ profiles: data });
});

app.post("/api/admin/clients/:id/block", authenticate, requireAdmin, async (req, res) => {
  const { id } = req.params;
  const reason = req.body?.reason;
  if (!isUuid(id)) return sendError(res, 400, "O identificador do cliente é inválido.");
  if (typeof reason !== "string" || !reason.trim() || reason.trim().length > 1000) {
    return sendError(res, 400, "Indica o motivo do bloqueio, com um máximo de 1000 caracteres.");
  }

  const { data, error } = await database
    .from("profiles")
    .update({
      blocked_at: new Date().toISOString(),
      block_reason: reason.trim(),
      blocked_by: req.account.profile.id,
    })
    .eq("id", id)
    .eq("role", "client")
    .select("id, blocked_at, block_reason")
    .maybeSingle();
  if (error) return sendError(res, 500, "Não foi possível bloquear este cliente.");
  if (!data) return sendError(res, 404, "Cliente não encontrado.");
  return res.json({ client: data });
});

app.delete("/api/admin/clients/:id/block", authenticate, requireAdmin, async (req, res) => {
  const { id } = req.params;
  if (!isUuid(id)) return sendError(res, 400, "O identificador do cliente é inválido.");

  const { data, error } = await database
    .from("profiles")
    .update({ blocked_at: null, block_reason: "", blocked_by: null })
    .eq("id", id)
    .eq("role", "client")
    .select("id")
    .maybeSingle();
  if (error) return sendError(res, 500, "Não foi possível desbloquear este cliente.");
  if (!data) return sendError(res, 404, "Cliente não encontrado.");
  return res.json({ unblocked: true });
});

app.post("/api/admin/admins", authenticate, requireSuperAdmin, async (req, res) => {
  const { name, email, password } = req.body || {};
  if (![name, email, password].every((value) => typeof value === "string" && value.trim())) {
    return sendError(res, 400, "Preenche o nome, email e palavra-passe inicial.");
  }
  if (name.trim().length < 3 || password.length < 8) {
    return sendError(res, 400, "O nome deve ter pelo menos 3 caracteres e a palavra-passe pelo menos 8.");
  }

  const { data: created, error: createError } = await database.auth.admin.createUser({
    email: email.trim().toLowerCase(),
    password,
    email_confirm: true,
    user_metadata: { name: name.trim() },
  });
  if (createError) return sendError(res, 400, authErrorMessage(createError, "Não foi possível criar a conta de administrador. Verifica os dados e tenta novamente."));
  if (!created.user) return sendError(res, 500, "A criação da conta de administrador não devolveu os dados do utilizador.");

  const { data: profile, error: profileError } = await database
    .from("profiles")
    .update({ role: "admin", name: name.trim() })
    .eq("id", created.user.id)
    .select("id, email, name, phone, role, policy_accepted, rules_seen, onboarded, share_progress, blocked_at, block_reason, blocked_by, created_at")
    .single();
  if (profileError) {
    const { error: cleanupError } = await database.auth.admin.deleteUser(created.user.id);
    return sendError(
      res,
      500,
      cleanupError
        ? "A conta foi criada, mas não foi possível atribuir a função nem removê-la. Contacta o administrador do sistema."
        : "Não foi possível atribuir a função de administrador; a nova conta foi removida.",
    );
  }
  return res.status(201).json({ profile: publicProfile(created.user, profile) });
});

app.get("/api/records/:type", authenticate, async (req, res) => {
  const { type } = req.params;
  if (!recordTypes.has(type)) return sendError(res, 404, "Tipo de registo desconhecido.");
  if (req.account.profile.role === "client" && req.account.profile.blocked_at
    && !["messages", "complaints"].includes(type)) {
    return sendError(res, 403, blockedAccountMessage(req.account.profile.block_reason));
  }
  let query = database.from("member_records").select("owner_id, record_id, payload").eq("record_type", type);
  if (!["admin", "superadmin"].includes(req.account.profile.role)) {
    query = query.eq("owner_id", req.account.profile.id);
  }
  const { data, error } = await query.order("created_at", { ascending: false });
  if (error) return sendError(res, 500, "Não foi possível carregar os registos do cliente.");
  return res.json({
    records: data.map((record) => type === "notifications"
      ? { ...record.payload, to: record.owner_id }
      : { ...record.payload, userId: record.owner_id }),
  });
});

app.put("/api/records/:type", authenticate, async (req, res) => {
  const { type } = req.params;
  const records = req.body?.records;
  if (!recordTypes.has(type)) return sendError(res, 404, "Tipo de registo desconhecido.");
  if (req.account.profile.role === "client" && req.account.profile.blocked_at
    && !["messages", "complaints"].includes(type)) {
    return sendError(res, 403, blockedAccountMessage(req.account.profile.block_reason));
  }
  if (!Array.isArray(records) || records.length > 1000) {
    return sendError(res, 400, "Os registos devem estar numa lista com, no máximo, 1000 elementos.");
  }

  const admin = ["admin", "superadmin"].includes(req.account.profile.role);
  const existingRecords = new Map();
  if (!admin) {
    const recordIds = [...new Set(records
      .map((record) => record?.id)
      .filter((recordId) => typeof recordId === "string" && recordId))];
    if (recordIds.length) {
      const { data, error } = await database
        .from("member_records")
        .select("record_id, payload")
        .eq("owner_id", req.account.profile.id)
        .eq("record_type", type)
        .in("record_id", recordIds);
      if (error) {
        console.error("Não foi possível carregar os registos existentes:", error.message);
        return sendError(res, 500, "Não foi possível validar os registos do cliente.");
      }
      for (const existing of data) existingRecords.set(existing.record_id, existing.payload);
    }
  }

  const rows = [];
  for (const record of records) {
    if (!record || typeof record !== "object" || typeof record.id !== "string" || !record.id) {
      return sendError(res, 400, "Todos os registos devem ter um identificador de texto.");
    }
    let payload = { ...record };
    if (!admin) {
      if (record.userId !== req.account.profile.id) {
        return sendError(res, 403, "Só podes guardar registos pertencentes à tua conta.");
      }
      const existing = existingRecords.get(record.id);
      if (type === "bookings") {
        if (!existing && record.status !== "Pendente") {
          return sendError(res, 403, "Os novos agendamentos devem começar com o estado pendente.");
        }
        if (existing) {
          payload.status = existing.status;
          if (record.status === "Cancelado" && ["Pendente", "Confirmado"].includes(existing.status)) {
            payload.status = "Cancelado";
          }
        }
      }
      if (["messages", "complaints"].includes(type)) {
        if (!existing && record.status !== "Aberta") {
          return sendError(res, 403, "Os novos pedidos de suporte devem começar com o estado aberto.");
        }
        if (existing) {
          payload.status = existing.status;
          for (const field of ["reply", "replyDate"]) {
            if (Object.hasOwn(existing, field)) payload[field] = existing[field];
            else delete payload[field];
          }
        }
      }
    }
    const ownerId = admin && type === "notifications" && record.to === "admin"
      ? req.account.profile.id
      : payload.userId;
    if (typeof ownerId !== "string" || !ownerId) return sendError(res, 400, "É necessário indicar o titular do registo.");
    rows.push({ owner_id: ownerId, record_type: type, record_id: record.id, payload });
  }

  if (!rows.length) return res.json({ saved: 0 });
  const { error } = await database
    .from("member_records")
    .upsert(rows, { onConflict: "owner_id,record_type,record_id" });
  if (error) return sendError(res, 500, "Não foi possível guardar os registos do cliente.");
  return res.json({ saved: rows.length });
});

app.get("/api/colleagues", authenticate, requireClient, async (req, res) => {
  const { data, error } = await database
    .from("profiles")
    .select("id, name")
    .eq("role", "client")
    .neq("id", req.account.profile.id)
    .order("name", { ascending: true });
  if (error) {
    console.error("Não foi possível carregar a lista de clientes:", { code: error.code, message: error.message });
    return sendError(res, 500, "Não foi possível carregar a lista de clientes.");
  }
  return res.json({ colleagues: data });
});

app.get("/api/progress/shared", authenticate, requireClient, async (req, res) => {
  const { data: profiles, error: profilesError } = await database
    .from("profiles")
    .select("id, name")
    .eq("role", "client")
    .eq("share_progress", true)
    .neq("id", req.account.profile.id);
  if (profilesError) return sendError(res, 500, "Não foi possível carregar os perfis com progresso partilhado.");
  if (!profiles.length) return res.json({ progress: [] });

  const names = new Map(profiles.map((profile) => [profile.id, profile.name]));
  const { data, error } = await database
    .from("member_records")
    .select("owner_id, record_id, payload, created_at")
    .eq("record_type", "progress")
    .in("owner_id", profiles.map((profile) => profile.id))
    .order("created_at", { ascending: false })
    .limit(500);
  if (error) return sendError(res, 500, "Não foi possível carregar o progresso partilhado dos clientes.");

  return res.json({
    progress: data.map((record) => ({
      id: record.record_id,
      userName: names.get(record.owner_id),
      weight: record.payload.weight,
      height: record.payload.height || "",
      notes: record.payload.notes || "",
      date: record.payload.date || record.created_at,
    })),
  });
});

app.get("/api/conversations", authenticate, requireClient, async (req, res) => {
  const userId = req.account.profile.id;
  const { data, error } = await database
    .from("direct_messages")
    .select("sender_id, recipient_id, body, created_at, read_at")
    .or(`sender_id.eq.${userId},recipient_id.eq.${userId}`)
    .order("created_at", { ascending: false })
    .limit(1000);
  if (error) {
    console.error("Não foi possível carregar as conversas:", { code: error.code, message: error.message });
    return sendError(res, 500, "Não foi possível carregar as conversas.");
  }

  const peerIds = [...new Set(data.map((message) =>
    message.sender_id === userId ? message.recipient_id : message.sender_id
  ))];
  if (!peerIds.length) return res.json({ conversations: [] });

  const { data: profiles, error: profilesError } = await database
    .from("profiles")
    .select("id, name")
    .eq("role", "client")
    .in("id", peerIds);
  if (profilesError) {
    console.error("Não foi possível carregar os participantes da conversa:", { code: profilesError.code, message: profilesError.message });
    return sendError(res, 500, "Não foi possível carregar os participantes da conversa.");
  }

  const names = new Map(profiles.map((profile) => [profile.id, profile.name]));
  const conversations = new Map();
  for (const message of data) {
    const userIdForConversation = message.sender_id === userId
      ? message.recipient_id
      : message.sender_id;
    if (!names.has(userIdForConversation)) continue;
    const conversation = conversations.get(userIdForConversation) || {
      userId: userIdForConversation,
      name: names.get(userIdForConversation),
      lastMessage: message.body,
      date: message.created_at,
      unread: 0,
    };
    if (message.recipient_id === userId && !message.read_at) conversation.unread++;
    conversations.set(userIdForConversation, conversation);
  }
  return res.json({ conversations: [...conversations.values()] });
});

app.get("/api/conversations/:peerId/messages", authenticate, requireClient, async (req, res) => {
  const userId = req.account.profile.id;
  const peerId = req.params.peerId;
  if (!isUuid(peerId) || peerId === userId) return sendError(res, 400, "O participante da conversa é inválido.");

  const { data: peer, error: peerError } = await database
    .from("profiles")
    .select("id")
    .eq("id", peerId)
    .eq("role", "client")
    .maybeSingle();
  if (peerError) return sendError(res, 500, "Não foi possível carregar o participante da conversa.");
  if (!peer) return sendError(res, 404, "Cliente não encontrado.");

  const { data, error } = await database
    .from("direct_messages")
    .select("id, sender_id, recipient_id, body, created_at")
    .or(`and(sender_id.eq.${userId},recipient_id.eq.${peerId}),and(sender_id.eq.${peerId},recipient_id.eq.${userId})`)
    .order("created_at", { ascending: false })
    .limit(200);
  if (error) return sendError(res, 500, "Não foi possível carregar as mensagens da conversa.");

  const { error: readError } = await database
    .from("direct_messages")
    .update({ read_at: new Date().toISOString() })
    .eq("sender_id", peerId)
    .eq("recipient_id", userId)
    .is("read_at", null);
  if (readError) return sendError(res, 500, "Não foi possível atualizar o estado de leitura das mensagens.");
  return res.json({ messages: data.reverse() });
});

app.post("/api/conversations/:peerId/messages", authenticate, requireClient, async (req, res) => {
  const userId = req.account.profile.id;
  const peerId = req.params.peerId;
  const message = req.body?.message;
  if (!isUuid(peerId) || peerId === userId) return sendError(res, 400, "O participante da conversa é inválido.");
  if (typeof message !== "string" || !message.trim() || message.trim().length > 2000) {
    return sendError(res, 400, "A mensagem deve ter entre 1 e 2000 caracteres.");
  }

  const { data: peer, error: peerError } = await database
    .from("profiles")
    .select("id")
    .eq("id", peerId)
    .eq("role", "client")
    .maybeSingle();
  if (peerError) return sendError(res, 500, "Não foi possível carregar o participante da conversa.");
  if (!peer) return sendError(res, 404, "Cliente não encontrado.");

  const { data, error } = await database
    .from("direct_messages")
    .insert({ sender_id: userId, recipient_id: peerId, body: message.trim() })
    .select("id, sender_id, recipient_id, body, created_at")
    .single();
  if (error) return sendError(res, 500, "Não foi possível enviar a mensagem.");
  return res.status(201).json({ message: data });
});

app.post("/api/notifications", authenticate, async (req, res) => {
  const { to, title, message } = req.body || {};
  if (typeof to !== "string" || typeof title !== "string" || typeof message !== "string" || !title.trim() || !message.trim()) {
    return sendError(res, 400, "Indica o destinatário, o título e a mensagem da notificação.");
  }
  const admin = ["admin", "superadmin"].includes(req.account.profile.role);
  if (!admin && to !== "admin") return sendError(res, 403, "Os clientes só podem enviar notificações aos administradores do ginásio.");

  let query = database.from("profiles").select("id, role");
  if (to === "admin") query = query.in("role", ["admin", "superadmin"]);
  else if (to === "all") query = query.eq("role", "client");
  else query = query.eq("id", to);
  const { data: recipients, error: recipientsError } = await query;
  if (recipientsError) return sendError(res, 500, "Não foi possível identificar os destinatários da notificação.");
  if (!recipients.length) return sendError(res, 404, "Não foram encontrados destinatários para esta notificação.");

  const id = randomUUID();
  const payloads = recipients.map((recipient) => ({
    owner_id: recipient.id,
    record_type: "notifications",
    record_id: id,
    payload: {
      id,
      to: recipient.id,
      title: title.trim(),
      message: message.trim(),
      date: new Date().toISOString(),
      read: false,
    },
  }));
  const { error } = await database.from("member_records").upsert(payloads, {
    onConflict: "owner_id,record_type,record_id",
  });
  if (error) return sendError(res, 500, "Não foi possível enviar as notificações.");
  return res.json({ sent: payloads.length });
});

app.get("/", (_req, res) => res.sendFile(path.join(publicRoot, "index.html")));
app.use("/css", express.static(path.join(publicRoot, "css")));
app.use("/js", express.static(path.join(publicRoot, "js")));
app.use((err, _req, res, _next) => {
  if (err instanceof SyntaxError && "body" in err) return sendError(res, 400, "O corpo do pedido deve conter JSON válido.");
  if (err?.type === "entity.too.large") {
    return sendError(res, 413, "O conteúdo enviado excede o limite suportado. Reduz ou remove algumas imagens e tenta novamente.");
  }
  console.error(err);
  return sendError(res, 500, "Ocorreu um erro inesperado no servidor.");
});

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  app.listen(port, () => console.log(`Pulso Fitness server listening on port ${port}`));
}

export default app;

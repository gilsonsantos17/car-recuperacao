// C.A.R — recuperação de senha pelo Render (código por e-mail + Supabase Auth Admin)
// Sem dependências: só Node 18+ (fetch nativo).
const http = require("http");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const SECRET = process.env.RECOVERY_SECRET || "";
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "*").split(",").map(s => s.trim());
const EMAIL_FROM = process.env.EMAIL_FROM || "C.A.R Investimentos <no-reply@example.com>";
const RESEND_KEY = process.env.RESEND_API_KEY || "";
const BREVO_KEY = process.env.BREVO_API_KEY || "";

const configurado = Boolean(SUPABASE_URL && SERVICE_KEY && SECRET && (RESEND_KEY || BREVO_KEY));
const hashCodigo = (email, codigo) =>
  crypto.createHmac("sha256", SECRET).update(email + ":" + codigo).digest("hex");

function cors(req, res) {
  const origem = req.headers.origin || "";
  res.setHeader("Access-Control-Allow-Origin",
    ALLOWED_ORIGINS.includes("*") || ALLOWED_ORIGINS.includes(origem) ? (origem || "*") : ALLOWED_ORIGINS[0]);
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
}
function json(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}
async function corpo(req) {
  let dados = "";
  for await (const parte of req) dados += parte;
  try { return JSON.parse(dados || "{}"); } catch { return {}; }
}
async function supabase(path, init = {}) {
  const r = await fetch(SUPABASE_URL + path, {
    ...init,
    headers: {
      apikey: SERVICE_KEY,
      Authorization: "Bearer " + SERVICE_KEY,
      "Content-Type": "application/json",
      Prefer: "return=representation",
      ...(init.headers || {})
    }
  });
  const dados = await r.json().catch(() => null);
  if (!r.ok) throw new Error((dados && (dados.message || dados.msg)) || ("Supabase HTTP " + r.status));
  return dados;
}
async function buscarUsuario(email) {
  // Lista usuários do Auth (Admin API) e encontra pelo e-mail
  for (let page = 1; page <= 20; page++) {
    const dados = await supabase(`/auth/v1/admin/users?page=${page}&per_page=200`);
    const usuarios = dados.users || [];
    const achado = usuarios.find(u => (u.email || "").toLowerCase() === email);
    if (achado) return achado;
    if (usuarios.length < 200) break;
  }
  return null;
}
async function enviarEmail(email, codigo) {
  const assunto = "C.A.R — seu código de recuperação de senha";
  const html = `<div style="font-family:Arial,sans-serif;color:#07233f">
    <h2>C.A.R Financiamento e Investimento</h2>
    <p>Seu código de recuperação de senha é:</p>
    <p style="font-size:32px;font-weight:bold;letter-spacing:6px">${codigo}</p>
    <p>Ele vale por 10 minutos. Se você não pediu, ignore este e-mail.</p></div>`;
  if (RESEND_KEY) {
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: "Bearer " + RESEND_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ from: EMAIL_FROM, to: [email], subject: assunto, html })
    });
    if (!r.ok) throw new Error("Falha ao enviar e-mail (Resend HTTP " + r.status + ")");
    return;
  }
  const m = EMAIL_FROM.match(/^(.*?)\s*<(.+)>$/);
  const r = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": BREVO_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({
      sender: { name: m ? m[1] : "C.A.R", email: m ? m[2] : EMAIL_FROM },
      to: [{ email }], subject: assunto, htmlContent: html
    })
  });
  if (!r.ok) throw new Error("Falha ao enviar e-mail (Brevo HTTP " + r.status + ")");
}

const servidor = http.createServer(async (req, res) => {
  cors(req, res);
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname === "/health") return json(res, 200, { ok: true, configurado });
    if (!configurado) return json(res, 503, { mensagem: "Serviço de recuperação ainda não configurado." });

    if (url.pathname === "/recovery/request" && req.method === "POST") {
      const { email: bruto } = await corpo(req);
      const email = String(bruto || "").trim().toLowerCase();
      // Resposta genérica sempre (não revela se o e-mail existe)
      const generica = { mensagem: "Se o e-mail estiver cadastrado, o código foi enviado." };
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json(res, 200, generica);
      const usuario = await buscarUsuario(email);
      if (!usuario) return json(res, 200, generica);
      const recentes = await supabase(
        `/rest/v1/car_recovery_codes?email=eq.${encodeURIComponent(email)}&criado_em=gte.${new Date(Date.now() - 3600e3).toISOString()}&select=id`);
      if (Array.isArray(recentes) && recentes.length >= 5) return json(res, 200, generica);
      const codigo = String(crypto.randomInt(100000, 1000000));
      await supabase("/rest/v1/car_recovery_codes", {
        method: "POST",
        body: JSON.stringify({
          email, codigo_hash: hashCodigo(email, codigo),
          expira_em: new Date(Date.now() + 10 * 60e3).toISOString()
        })
      });
      await enviarEmail(email, codigo);
      return json(res, 200, generica);
    }

    if (url.pathname === "/recovery/confirm" && req.method === "POST") {
      const { email: bruto, codigo, novaSenha } = await corpo(req);
      const email = String(bruto || "").trim().toLowerCase();
      if (!/^\d{6}$/.test(String(codigo || ""))) return json(res, 400, { mensagem: "Código inválido." });
      if (String(novaSenha || "").length < 8) return json(res, 400, { mensagem: "A nova senha precisa de pelo menos 8 caracteres." });
      const registros = await supabase(
        `/rest/v1/car_recovery_codes?email=eq.${encodeURIComponent(email)}&usado_em=is.null&order=criado_em.desc&limit=1`);
      const reg = Array.isArray(registros) && registros[0];
      if (!reg || new Date(reg.expira_em) < new Date() || reg.tentativas >= 5)
        return json(res, 400, { mensagem: "Código expirado. Peça um novo código." });
      const confere = crypto.timingSafeEqual(
        Buffer.from(hashCodigo(email, String(codigo))), Buffer.from(reg.codigo_hash));
      if (!confere) {
        await supabase(`/rest/v1/car_recovery_codes?id=eq.${reg.id}`, {
          method: "PATCH", body: JSON.stringify({ tentativas: reg.tentativas + 1 })
        });
        return json(res, 400, { mensagem: "Código inválido." });
      }
      const usuario = await buscarUsuario(email);
      if (!usuario) return json(res, 400, { mensagem: "Conta não encontrada." });
      await supabase(`/auth/v1/admin/users/${usuario.id}`, {
        method: "PUT", body: JSON.stringify({ password: String(novaSenha) })
      });
      await supabase(`/rest/v1/car_recovery_codes?id=eq.${reg.id}`, {
        method: "PATCH", body: JSON.stringify({ usado_em: new Date().toISOString() })
      });
      return json(res, 200, { mensagem: "Senha trocada com sucesso." });
    }

    return json(res, 404, { mensagem: "Rota não encontrada." });
  } catch (e) {
    console.error(e);
    return json(res, 500, { mensagem: "Erro no serviço de recuperação. Tente novamente." });
  }
});

servidor.listen(PORT, () => console.log("C.A.R recovery ouvindo na porta " + PORT + " (configurado: " + configurado + ")"));

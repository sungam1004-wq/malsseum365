// 말씀365 — 서버 측 프록시 (Netlify Functions v2)
// 브라우저 → /api/* (같은 도메인) → 이 함수 → Google Apps Script(웹 앱) → 구글 시트
//
// 환경 변수 (Netlify > Site configuration > Environment variables)
//   GAS_URL         Apps Script 웹 앱 주소 (…/exec)            [필수]
//   GAS_SECRET      Apps Script 스크립트 속성 API_SECRET 과 같은 값 [필수]
//   SESSION_SECRET  로그인 토큰 서명용 임의 문자열(32자 이상)     [필수]
//   GROUP_CODE      청년부 입장 코드 (처음 가입할 때만 필요)       [권장]
//   ADMIN_CODE      관리자 코드 (진단 상세·글 관리·PIN 초기화)     [권장]
//
// 브라우저에는 GAS_URL·비밀값이 절대 전달되지 않습니다.

import crypto from "node:crypto";

export const config = { path: "/api/*" };

const VERSION = "2026-12-12";
const TOKEN_DAYS = 60;
// 2027년 새 출발(2026-12-25)에 계정을 모두 지웠어요. 이 시각보다 먼저 받은 로그인은 더 이상 쓸 수 없어요.
const TOKENS_VALID_FROM = Date.parse("2026-12-25T11:45:00Z");
const GAS_TIMEOUT_MS = 9000;
const MAX_DAY = 400;

/* ------------------------------------------------------------------ */
/* 공통 유틸                                                           */
/* ------------------------------------------------------------------ */
const env = (k) => {
  try { if (globalThis.Netlify?.env?.get) { const v = Netlify.env.get(k); if (v != null) return String(v).trim(); } } catch {}
  return (process.env[k] || "").trim();
};

class ApiError extends Error {
  constructor(status, code, message, hint = "", extra = {}) {
    super(message); this.status = status; this.code = code; this.hint = hint; this.extra = extra;
  }
}

const json = (status, body) => new Response(JSON.stringify(body), {
  status,
  headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  },
});

const rid = () => crypto.randomBytes(6).toString("hex");

// 오류 문자열에서 민감할 수 있는 내용(주소, 이메일, 긴 토큰)을 가림
function sanitize(s, max = 180) {
  return String(s || "")
    .replace(/<[^>]*>/g, " ")
    .replace(/https?:\/\/\S+/g, "[주소]")
    .replace(/[\w.+-]+@[\w-]+\.[\w.]+/g, "[이메일]")
    .replace(/[A-Za-z0-9_\-]{24,}/g, "[값]")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

const b64u = (buf) => Buffer.from(buf).toString("base64url");
const fromB64u = (s) => Buffer.from(s, "base64url");

function safeEqual(a, b) {
  const A = Buffer.from(String(a)), B = Buffer.from(String(b));
  if (A.length !== B.length) return false;
  return crypto.timingSafeEqual(A, B);
}

/* ------------------------------------------------------------------ */
/* 입력 검증                                                           */
/* ------------------------------------------------------------------ */
function vName(n) {
  const s = String(n || "").trim().replace(/[<>"'`,;\\]/g, "").slice(0, 12);
  if (!s) throw new ApiError(400, "BAD_NAME", "이름을 입력해주세요.");
  return s;
}
function vPin(p) {
  const s = String(p || "").trim();
  if (!/^\d{4,6}$/.test(s)) throw new ApiError(400, "BAD_PIN", "비밀번호(PIN)는 숫자 4~6자리여야 해요.");
  return s;
}
function vDay(d) {
  const n = Number(d);
  if (!Number.isInteger(n) || n < 0 || n > MAX_DAY) throw new ApiError(400, "BAD_DAY", "날짜 번호가 올바르지 않아요.");
  return n;
}
function vDays(arr) {
  if (!Array.isArray(arr) || arr.length > MAX_DAY + 1) throw new ApiError(400, "BAD_DAYS", "체크 기록 형식이 올바르지 않아요.");
  return [...new Set(arr.map(vDay))].sort((a, b) => a - b);
}

/* ------------------------------------------------------------------ */
/* 세션 토큰 (HMAC 서명)                                               */
/* ------------------------------------------------------------------ */
function sessionKey() {
  const k = env("SESSION_SECRET");
  if (k.length < 16) throw new ApiError(500, "CONFIG_SESSION_SECRET", "서버 설정이 끝나지 않았어요.", "관리자: Netlify 환경 변수 SESSION_SECRET(32자 이상)을 설정하세요.");
  return k;
}
function signToken(payload) {
  const body = b64u(JSON.stringify(payload));
  const sig = b64u(crypto.createHmac("sha256", sessionKey()).update(body).digest());
  return body + "." + sig;
}
function readToken(req) {
  const h = req.headers.get("authorization") || "";
  const t = h.startsWith("Bearer ") ? h.slice(7).trim() : "";
  if (!t || !t.includes(".")) return null;
  const [body, sig] = t.split(".");
  const expect = b64u(crypto.createHmac("sha256", sessionKey()).update(body).digest());
  if (!safeEqual(sig, expect)) return null;
  let p; try { p = JSON.parse(fromB64u(body).toString("utf8")); } catch { return null; }
  if (!p || !p.n || !p.exp || Date.now() > p.exp) return null;
  if (!p.iat || p.iat < TOKENS_VALID_FROM) return null;
  return p; // { n: 이름, r: "member"|"admin", exp }
}
function requireMember(req) {
  const p = readToken(req);
  if (!p) throw new ApiError(401, "AUTH_REQUIRED", "로그인이 필요해요.", "이름과 PIN으로 다시 들어와 주세요.");
  return p;
}
function requireAdmin(req) {
  const p = requireMember(req);
  if (p.r !== "admin") throw new ApiError(403, "ADMIN_ONLY", "관리자만 할 수 있어요.", "설정 → 관리자 모드에서 관리자 코드를 입력하세요.");
  return p;
}
function issue(name, role) {
  return signToken({ n: name, r: role, iat: Date.now(), exp: Date.now() + TOKEN_DAYS * 86400000 });
}

/* PIN 해시: scrypt(pin, salt + SESSION_SECRET) — 시트에는 해시와 salt만 저장 */
function hashPin(pin, salt) {
  return crypto.scryptSync(pin, salt + "|" + sessionKey(), 32).toString("hex");
}

/* 아주 단순한 로그인 시도 제한 (함수 인스턴스 메모리 기준) */
const fails = new Map();
function checkRate(key) {
  const f = fails.get(key);
  if (f && f.n >= 5 && Date.now() - f.t < 5 * 60000) {
    throw new ApiError(429, "TOO_MANY_ATTEMPTS", "비밀번호를 여러 번 틀렸어요. 5분 뒤에 다시 시도해주세요.");
  }
}
function noteFail(key) { const f = fails.get(key) || { n: 0, t: 0 }; fails.set(key, { n: f.n + 1, t: Date.now() }); }
function clearFail(key) { fails.delete(key); }

/* ------------------------------------------------------------------ */
/* Google Apps Script 호출 (리디렉션 직접 처리)                         */
/* ------------------------------------------------------------------ */
// Apps Script 웹 앱은 POST 요청에 302 로 응답하고, 실제 결과는
// script.googleusercontent.com 의 일회용 주소를 GET 으로 받아야 합니다.
// 리디렉션을 수동으로 따라가며 각 단계의 상태 코드를 기록합니다.
async function callGas(action, data = {}, trace = null) {
  const url = env("GAS_URL"), secret = env("GAS_SECRET");
  if (!url) throw new ApiError(500, "CONFIG_GAS_URL", "서버에 구글 시트 주소가 설정되지 않았어요.", "관리자: Netlify 환경 변수 GAS_URL을 설정하세요.");
  if (!/^https:\/\/script\.google\.com\/(a\/[^/]+\/)?macros\/s\/[\w-]+\/exec$/.test(url))
    throw new ApiError(500, "CONFIG_GAS_URL_FORMAT", "GAS_URL 형식이 올바르지 않아요.", "…/macros/s/…/exec 형태의 웹 앱 주소여야 해요. (/dev, /edit 주소는 안 돼요)");
  if (!secret) throw new ApiError(500, "CONFIG_GAS_SECRET", "서버에 구글 시트 비밀값이 설정되지 않았어요.", "관리자: Netlify 환경 변수 GAS_SECRET을 설정하세요.");

  const body = JSON.stringify({ action, secret, ...data });
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), GAS_TIMEOUT_MS);
  const hops = [];
  let res, cur = url, method = "POST", t0 = Date.now();
  try {
    for (let i = 0; i < 6; i++) {
      res = await fetch(cur, {
        method,
        headers: method === "POST" ? { "content-type": "application/json" } : {},
        body: method === "POST" ? body : undefined,
        redirect: "manual",
        signal: ctl.signal,
      });
      const host = new URL(cur).hostname;
      hops.push({ host, method, status: res.status });
      if (![301, 302, 303, 307, 308].includes(res.status)) break;
      const loc = res.headers.get("location");
      if (!loc) break;
      const next = new URL(loc, cur);
      if (/accounts\.google\.com$/.test(next.hostname) || /ServiceLogin|signin/i.test(next.pathname)) {
        hops.push({ host: next.hostname, method: "GET", status: "login" });
        throw new ApiError(502, "GAS_LOGIN_REDIRECT", "구글이 데이터 대신 로그인 화면으로 보냈어요.",
          "Apps Script 배포의 ‘액세스 권한이 있는 사용자’가 ‘모든 사용자’인지, GAS_URL이 최신 배포 주소인지 확인하세요.",
          { hops });
      }
      // 307/308 은 메서드 유지, 그 외(302/303)는 GET 으로 결과를 받음
      method = (res.status === 307 || res.status === 308) ? method : "GET";
      cur = next.toString();
    }
  } catch (e) {
    clearTimeout(timer);
    if (e instanceof ApiError) { if (trace) Object.assign(trace, { hops, ms: Date.now() - t0 }); throw e; }
    if (trace) Object.assign(trace, { hops, ms: Date.now() - t0 });
    if (e.name === "AbortError")
      throw new ApiError(504, "GAS_TIMEOUT", `구글 시트가 ${GAS_TIMEOUT_MS / 1000}초 안에 응답하지 않았어요.`, "잠시 뒤 다시 시도하세요. 계속되면 시트의 데이터 양이나 Apps Script 실행 기록을 확인하세요.", { hops });
    throw new ApiError(502, "GAS_NETWORK", "서버가 구글에 접속하지 못했어요.", "구글 서비스 장애이거나 GAS_URL의 배포가 삭제(보관)되었을 수 있어요.", { hops, cause: sanitize(e.message, 80) });
  }
  clearTimeout(timer);
  if (trace) Object.assign(trace, { hops, ms: Date.now() - t0 });

  const ctype = res.headers.get("content-type") || "";
  const text = await res.text();
  if (res.status === 404)
    throw new ApiError(502, "GAS_NOT_FOUND", "구글 시트 주소(배포)를 찾을 수 없어요.", "배포가 보관(삭제)되었거나 GAS_URL이 잘못됐어요. 배포 관리의 웹 앱 URL과 비교하세요.", { hops, upstreamStatus: 404 });
  if (res.status >= 400)
    throw new ApiError(502, "GAS_HTTP_" + res.status, `구글 시트가 HTTP ${res.status} 오류를 보냈어요.`, "Apps Script 실행 기록(왼쪽 ‘실행’ 메뉴)에서 오류를 확인하세요.", { hops, upstreamStatus: res.status });

  let j = null;
  try { j = JSON.parse(text); } catch {}
  if (!j) {
    const low = text.toLowerCase();
    let code = "GAS_NOT_JSON", msg = "구글 시트가 데이터(JSON) 대신 다른 화면을 보냈어요.", hint = "Apps Script 코드가 최신인지, 저장 후 새 버전으로 배포했는지 확인하세요.";
    if (/dopost|doget|스크립트 함수를 찾을 수 없|script function not found/.test(low)) {
      code = "GAS_NO_HANDLER"; msg = "Apps Script에 doPost 함수가 없어요."; hint = "새 Code.gs 전체를 붙여넣고 저장한 뒤 ‘새 버전’으로 배포하세요.";
    } else if (/authoriz|승인|권한/.test(low)) {
      code = "GAS_NEEDS_AUTH"; msg = "Apps Script 실행 권한 승인이 끝나지 않았어요."; hint = "편집기에서 함수를 한 번 ▶ 실행해 권한을 허용한 뒤 새 버전으로 배포하세요.";
    } else if (/typeerror|referenceerror|exception|error/.test(low)) {
      code = "GAS_SCRIPT_ERROR"; msg = "Apps Script 코드 실행 중 오류가 났어요."; hint = "스크립트가 구글 시트의 ‘확장 프로그램 → Apps Script’에서 만든 것인지 확인하세요.";
    }
    throw new ApiError(502, code, msg, hint, { hops, upstreamStatus: res.status, contentType: ctype.split(";")[0], snippet: sanitize(text, 160) });
  }
  if (j.ok === false) {
    if (j.error === "unauthorized")
      throw new ApiError(502, "GAS_SECRET_MISMATCH", "구글 시트가 서버의 비밀값을 거부했어요.", "Netlify의 GAS_SECRET과 Apps Script ‘스크립트 속성’의 API_SECRET이 똑같은지 확인하세요.", { hops });
    if (j.error === "no_secret_configured")
      throw new ApiError(502, "GAS_SECRET_NOT_SET", "Apps Script에 비밀값(API_SECRET)이 설정되지 않았어요.", "Apps Script → 프로젝트 설정 → 스크립트 속성에 API_SECRET을 추가하세요.", { hops });
    if (j.error === "unknown_action")
      throw new ApiError(502, "GAS_OLD_VERSION", "Apps Script 코드가 예전 버전이에요.", "새 Code.gs를 붙여넣고 ‘새 버전’으로 배포하세요.", { hops });
    if (j.error === "exists") throw new ApiError(409, "USER_EXISTS", "이미 등록된 이름이에요.", "본인이라면 PIN으로 로그인하고, 동명이인이면 ‘김민수A’처럼 구분해주세요.");
    if (j.error === "not_found") throw new ApiError(404, "NOT_FOUND", "대상을 찾을 수 없어요.");
    throw new ApiError(502, "GAS_REJECTED", "구글 시트가 요청을 처리하지 못했어요.", sanitize(j.error || "", 80));
  }
  return j;
}

/* ------------------------------------------------------------------ */
/* 라우트                                                              */
/* ------------------------------------------------------------------ */
async function readBody(req) {
  const t = await req.text();
  if (t.length > 20000) throw new ApiError(413, "BODY_TOO_LARGE", "보낸 내용이 너무 커요.");
  if (!t) return {};
  try { return JSON.parse(t); } catch { throw new ApiError(400, "BAD_JSON", "요청 형식이 올바르지 않아요."); }
}

function configStatus() {
  const url = env("GAS_URL");
  return {
    GAS_URL: !!url,
    GAS_URL_FORMAT: /^https:\/\/script\.google\.com\/(a\/[^/]+\/)?macros\/s\/[\w-]+\/exec$/.test(url),
    GAS_SECRET: !!env("GAS_SECRET"),
    SESSION_SECRET: env("SESSION_SECRET").length >= 16,
    GROUP_CODE: !!env("GROUP_CODE"),
    ADMIN_CODE: !!env("ADMIN_CODE"),
  };
}

async function diag(req) {
  const p = readToken(req);
  const isAdmin = p?.r === "admin";
  const steps = [];
  const cfg = configStatus();
  const missing = Object.entries(cfg).filter(([k, v]) => !v && !["GROUP_CODE", "ADMIN_CODE"].includes(k)).map(([k]) => k);
  steps.push({
    id: "function", ok: true, title: "Netlify 서버 함수", detail: `작동 중 (버전 ${VERSION})`,
  });
  steps.push({
    id: "config", ok: missing.length === 0,
    title: "서버 환경 변수",
    detail: Object.entries(cfg).map(([k, v]) => `${k}: ${v ? "설정됨" : "없음"}`).join(" · "),
    code: missing.length ? "CONFIG_MISSING" : undefined,
    hint: missing.length ? `Netlify → Site configuration → Environment variables 에서 ${missing.join(", ")} 를 설정한 뒤 다시 배포하세요.` : (!cfg.GROUP_CODE ? "GROUP_CODE가 없으면 누구나 가입할 수 있어요. 설정을 권장해요." : undefined),
  });
  if (missing.some((k) => k.startsWith("GAS"))) return { steps, ok: false };

  const trace = {};
  try {
    const r = await callGas("ping", {}, trace);
    steps.push({ id: "reach", ok: true, title: "구글 Apps Script 접속", detail: hopText(trace) });
    steps.push({ id: "secret", ok: true, title: "비밀값 확인", detail: "서버와 Apps Script의 비밀값이 일치해요." });
    const sheetsOk = r.sheets && r.sheets.records;
    steps.push({
      id: "sheet", ok: !!sheetsOk, title: "실제 구글 시트 연결",
      detail: isAdmin
        ? `시트 ‘${r.title || "?"}’ · 통독기록 ${r.counts?.records ?? 0}명 · 묵상나눔 ${r.counts?.memos ?? 0}개 · 사용자 ${r.counts?.users ?? 0}명 · 알림 ${r.counts?.alarms ?? 0}명 · 시트 시간대 ${r.tz || "?"}`
        : `구글 시트와 연결됨 · 등록 인원 ${r.counts?.users ?? 0}명 (자세한 내용은 관리자만)`,
      hint: sheetsOk ? undefined : "시트 탭이 아직 없어요. 첫 기록이 저장되면 자동으로 만들어져요.",
    });
    if (r.version && r.version !== VERSION)
      steps.push({ id: "version", ok: false, title: "Apps Script 코드 버전", detail: `시트 코드 ${r.version} / 서버 ${VERSION}`, code: "GAS_VERSION_MISMATCH", hint: "apps-script/Code.gs 최신본을 붙여넣고 새 버전으로 배포하세요." });
    // 쓰기 테스트(관리자만): 진단용 행을 쓰고 지움
    if (isAdmin) {
      const t2 = {};
      try {
        const w = await callGas("selftest", {}, t2);
        steps.push({ id: "write", ok: !!w.ok, title: "쓰기·삭제 테스트", detail: `진단 행을 저장하고 지웠어요 (${t2.ms}ms)` });
      } catch (e) { steps.push(errStep("write", "쓰기·삭제 테스트", e)); }
    }
    return { steps, ok: steps.every((s) => s.ok) };
  } catch (e) {
    const s = errStep("reach", "구글 Apps Script 접속", e);
    if (trace.hops) s.detail = (s.detail ? s.detail + " · " : "") + hopText(trace);
    steps.push(s);
    return { steps, ok: false };
  }
}
function hopText(t) {
  if (!t.hops) return "";
  return t.hops.map((h) => `${h.method} ${h.host} → ${h.status}`).join(" ⇒ ") + (t.ms != null ? ` (${t.ms}ms)` : "");
}
function errStep(id, title, e) {
  if (e instanceof ApiError) {
    return { id, ok: false, title, code: e.code, status: e.status, upstreamStatus: e.extra?.upstreamStatus, detail: e.message + (e.extra?.snippet ? ` — 응답 일부: “${e.extra.snippet}”` : "") + (e.extra?.cause ? ` (${e.extra.cause})` : ""), hint: e.hint };
  }
  return { id, ok: false, title, code: "UNKNOWN", status: 500, detail: sanitize(e?.message || e, 120) };
}

async function route(req) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/api\/?/, "").replace(/\/+$/, "");
  const m = req.method;

  // ---- 공개 ----
  if (m === "GET" && path === "health") {
    return { ok: true, version: VERSION, config: configStatus() };
  }
  if (m === "GET" && path === "diag") return { ok: true, diag: await diag(req) };

  // ---- 로그인/가입 ----
  if (m === "POST" && path === "auth/login") {
    const b = await readBody(req);
    const name = vName(b.name), pin = vPin(b.pin);
    checkRate("login:" + name);
    const u = await callGas("userGet", { name });
    if (!u.exists) throw new ApiError(404, "USER_NOT_FOUND", "등록되지 않은 이름이에요.", "처음이라면 ‘처음 왔어요’로 등록해주세요.");
    if (!safeEqual(hashPin(pin, u.salt), u.pinHash)) {
      noteFail("login:" + name);
      throw new ApiError(401, "WRONG_PIN", "PIN이 맞지 않아요.", "잊어버렸다면 담당 목사님께 PIN 초기화를 요청하세요.");
    }
    clearFail("login:" + name);
    if (u.status === "pending") {
      // 승인 전: 관리자 코드를 함께 넣은 경우(담당 목사님 본인)만 바로 승인하고 관리자로 들어가요.
      const ac = env("ADMIN_CODE"), given = String(b.adminCode || "").trim();
      if (ac && given) {
        checkRate("admin:" + name);
        if (!safeEqual(given, ac)) { noteFail("admin:" + name); throw new ApiError(403, "WRONG_ADMIN_CODE", "관리자 코드가 맞지 않아요."); }
        clearFail("admin:" + name);
        await callGas("userApprove", { name });
        return { ok: true, token: issue(name, "admin"), name, role: "admin" };
      }
      throw new ApiError(403, "PENDING_APPROVAL", "아직 관리자 승인을 기다리고 있어요.", "담당 목사님이 승인하면 들어올 수 있어요. 조금만 기다려 주세요!");
    }
    return { ok: true, token: issue(name, "member"), name, role: "member" };
  }
  if (m === "POST" && path === "auth/register") {
    const b = await readBody(req);
    const name = vName(b.name), pin = vPin(b.pin);
    const gc = env("GROUP_CODE");
    checkRate("reg:" + name);
    if (gc && !safeEqual(String(b.groupCode || "").trim(), gc)) {
      noteFail("reg:" + name);
      throw new ApiError(403, "WRONG_GROUP_CODE", "청년부 입장 코드가 맞지 않아요.", "단톡방 공지의 입장 코드를 확인해주세요.");
    }
    const salt = crypto.randomBytes(16).toString("hex");
    await callGas("userCreate", { name, salt, pinHash: hashPin(pin, salt), status: "pending" });
    // 가입 신청만 받아요. 관리자가 승인해야 로그인할 수 있어요.
    return { ok: true, pending: true, name };
  }
  if (m === "POST" && path === "auth/admin") {
    const p = requireMember(req);
    const b = await readBody(req);
    const ac = env("ADMIN_CODE");
    if (!ac) throw new ApiError(500, "CONFIG_ADMIN_CODE", "관리자 코드가 서버에 설정되지 않았어요.", "Netlify 환경 변수 ADMIN_CODE를 설정하세요.");
    checkRate("admin:" + p.n);
    if (!safeEqual(String(b.adminCode || "").trim(), ac)) { noteFail("admin:" + p.n); throw new ApiError(403, "WRONG_ADMIN_CODE", "관리자 코드가 맞지 않아요."); }
    clearFail("admin:" + p.n);
    return { ok: true, token: issue(p.n, "admin"), name: p.n, role: "admin" };
  }
  if (m === "GET" && path === "me") {
    const p = requireMember(req);
    return { ok: true, name: p.n, role: p.r, exp: p.exp };
  }

  // ---- 비공개 묵상 ----
// "공유하지 않기"로 저장한 글은 시트에 "[비공개] "를 붙여 저장해요.
// 서버가 걸러서, 비공개 글은 쓴 사람 본인과 관리자에게만 보내요.
const REACTS = ["❤️", "🙏", "👍", "😊", "😢"];
const PRIV_MARK = "[비공개] ";
const PRIV_RE = /^(\s*\[비공개\]\s*)+/;
function visibleMemos(list, p) {
  const isAdmin = p && p.r === "admin";
  return (Array.isArray(list) ? list : []).map((x) => {
    const t = String(x.text || "");
    const priv = PRIV_RE.test(t);
    return { ...x, text: priv ? t.replace(PRIV_RE, "") : t, priv };
  }).filter((x) => !x.priv || isAdmin || x.name === p.n);
}

  // ---- 읽기 (회원) ----
  if (m === "GET" && path === "rows") {
    requireMember(req);
    const r = await callGas("list");
    return { ok: true, rows: r.rows };
  }
  if (m === "GET" && path === "memos") {
    const p = requireMember(req);
    const r = await callGas("memos", { day: vDay(url.searchParams.get("day")) });
    return { ok: true, memos: visibleMemos(r.memos, p) };
  }
  if (m === "GET" && path === "recent") {
    const p = requireMember(req);
    const lim = Math.min(Math.max(parseInt(url.searchParams.get("limit") || "80", 10) || 80, 1), 200);
    const r = await callGas("recent", { limit: 200 });
    return { ok: true, memos: visibleMemos(r.memos, p).slice(0, lim) };
  }

  // ---- 쓰기 (본인만) — 이름은 항상 토큰에서 가져옴 ----
  if (m === "POST" && path === "days") {
    const p = requireMember(req);
    const b = await readBody(req);
    await callGas("save", { name: p.n, days: "D:" + vDays(b.days).join(",") });
    return { ok: true };
  }
  if (m === "POST" && path === "memo") {
    const p = requireMember(req);
    const b = await readBody(req);
    const text = String(b.text || "").replace(PRIV_RE, "").trim().slice(0, 1000);
    if (!text) throw new ApiError(400, "EMPTY_MEMO", "내용을 입력해주세요.");
    const priv = b.priv === true;
    await callGas("memoSave", { name: p.n, day: vDay(b.day), text: (priv ? PRIV_MARK : "") + text });
    return { ok: true };
  }
  if (m === "POST" && path === "react") {          // 묵상 공감 (카톡처럼 한 글에 한 사람 하나)
    const p = requireMember(req);
    const b = await readBody(req);
    const owner = vName(b.name), emoji = String(b.emoji || "");
    if (emoji && !REACTS.includes(emoji)) throw new ApiError(400, "BAD_REACT", "쓸 수 없는 공감이에요.");
    if (owner === p.n) throw new ApiError(400, "OWN_MEMO", "내 글에는 공감할 수 없어요.");
    const r = await callGas("memoReact", { owner, day: vDay(b.day), name: p.n, emoji, admin: p.r === "admin" });
    return { ok: true, reacts: r.reacts };
  }
  if (m === "DELETE" && path === "memo") {
    const p = requireMember(req);
    const b = await readBody(req);
    let target = p.n;
    if (b.name && b.name !== p.n) {               // 다른 사람 글 삭제 = 관리자만
      if (p.r !== "admin") throw new ApiError(403, "NOT_OWNER", "본인이 쓴 글만 삭제할 수 있어요.");
      target = vName(b.name);
    }
    await callGas("memoDelete", { name: target, day: vDay(b.day) });
    return { ok: true };
  }
  if (m === "POST" && path === "alarm") {
    const p = requireMember(req);
    const b = await readBody(req);
    const email = String(b.email || "").trim().slice(0, 100);
    const on = !!b.on && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
    if (b.on && !on) throw new ApiError(400, "BAD_EMAIL", "이메일 주소를 확인해주세요.");
    const appUrl = /^https:\/\/[\w.-]+(\/.*)?$/.test(b.appUrl || "") ? String(b.appUrl).slice(0, 200) : "";
    await callGas("alarmSave", { name: p.n, email, on, appUrl });
    return { ok: true };
  }

  // ---- 관리자 ----
  if (m === "POST" && path === "admin/reset-user") {
    requireAdmin(req);
    const b = await readBody(req);
    await callGas("userReset", { name: vName(b.name) });
    return { ok: true };
  }
  if (m === "POST" && path === "admin/approve") {
    requireAdmin(req);
    const b = await readBody(req);
    await callGas("userApprove", { name: vName(b.name) });
    return { ok: true };
  }
  if (m === "GET" && path === "admin/users") {
    requireAdmin(req);
    const r = await callGas("users");
    return { ok: true, users: r.users };
  }

  throw new ApiError(404, "NO_ROUTE", "없는 주소예요.");
}

export default async (req) => {
  const id = rid();
  try {
    if (!["GET", "POST", "DELETE"].includes(req.method)) throw new ApiError(405, "METHOD_NOT_ALLOWED", "허용되지 않은 요청 방식이에요.");
    const out = await route(req);
    return json(200, out);
  } catch (e) {
    const err = e instanceof ApiError ? e : new ApiError(500, "SERVER_ERROR", "서버 내부 오류가 났어요.", "잠시 뒤 다시 시도하세요. 계속되면 관리자에게 오류 번호를 알려주세요.");
    // 서버 로그에는 자세히(비밀값 제외), 응답에는 안전한 정보만
    console.error(JSON.stringify({ id, code: err.code, status: err.status, msg: e?.message, hops: err.extra?.hops, path: new URL(req.url).pathname }));
    const body = {
      ok: false,
      error: {
        code: err.code,
        status: err.status,
        message: err.message,
        hint: err.hint || undefined,
        upstreamStatus: err.extra?.upstreamStatus,
        hops: err.extra?.hops?.map((h) => `${h.method} ${h.host} → ${h.status}`),
        requestId: id,
      },
    };
    return json(err.status, body);
  }
};

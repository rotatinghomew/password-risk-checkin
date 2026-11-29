import { createHash, createPublicKey, verify } from 'node:crypto';

// 口令只在服务内部以 SHA-256 大写十六进制摘要形式参与核对，不向外返回。
export const hashPassword = (password) =>
  createHash('sha256').update(String(password)).digest('hex').toUpperCase();

const flatEqual = (a, b) => {
  const ka = Object.keys(a ?? {});
  const kb = Object.keys(b ?? {});
  return ka.length === kb.length && ka.every((k) => JSON.stringify(a[k]) === JSON.stringify(b[k]));
};

// 校验来源消息的 Ed25519 Compact JWS：载荷须与消息事实一致，kid 指向已知来源公钥。
export function verifyObservation(entry, keys) {
  const parts = typeof entry?.proof === 'string' ? entry.proof.split('.') : [];
  if (parts.length !== 3) return false;
  const [head, body, signature] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(head, 'base64url').toString());
    payload = JSON.parse(Buffer.from(body, 'base64url').toString());
  } catch {
    return false;
  }
  if (header.alg !== 'EdDSA' || !keys[header.kid]) return false;
  const expected = { iss: entry.issuer, ref: entry.id, kind: entry.kind, ...(entry.claims ?? {}) };
  if (!flatEqual(payload, expected)) return false;
  try {
    const key = createPublicKey({ key: keys[header.kid], format: 'jwk' });
    return verify(null, Buffer.from(`${head}.${body}`), key, Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  }
}

// 本地隐私查询：与资料接口 /risk 相同的 k-匿名语义，只回答“该摘要是否命中”。
export function createLocalRiskChecker(facts) {
  const passwords = new Map(facts.synthetic_passwords ?? []);
  const matches = facts.risk_matches ?? [];
  const known = new Set((facts.risk_sets ?? []).map(([name]) => name));
  return async (revision, hashHex) => {
    if (!known.has(revision)) {
      const error = new Error(`未知清单修订 ${revision}`);
      error.code = 'list-unavailable';
      throw error;
    }
    const prefix = hashHex.slice(0, 5);
    const suffixes = matches
      .filter(([name]) => name === revision)
      .map(([, label]) => hashPassword(passwords.get(label)))
      .filter((hash) => hash.startsWith(prefix))
      .map((hash) => hash.slice(prefix.length));
    return suffixes.includes(hashHex.slice(prefix.length));
  };
}

// 远程隐私查询：只把摘要前五位发给清单接口，清单内容不出接口。
export function createHttpRiskChecker(baseUrl) {
  return async (revision, hashHex) => {
    let response;
    try {
      response = await fetch(`${baseUrl}/risk?revision=${encodeURIComponent(revision)}&prefix=${hashHex.slice(0, 5)}`);
    } catch {
      const error = new Error('风险清单接口不可达');
      error.code = 'list-unavailable';
      throw error;
    }
    if (!response.ok) {
      const error = new Error(`风险清单接口拒绝修订 ${revision}`);
      error.code = 'list-unavailable';
      throw error;
    }
    const body = await response.json();
    return (body.suffixes ?? []).includes(hashHex.slice(5));
  };
}

export function createCore({ facts, observations = [], keys = {}, riskChecker }) {
  if (!riskChecker) throw new Error('缺少风险清单查询器');

  // 只采纳签名有效的来源消息；被篡改的一律隔离。
  const events = [];
  const rejected = [];
  for (const entry of [...observations].sort((a, b) => a.arrived_at - b.arrived_at)) {
    (verifyObservation(entry, keys) ? events : rejected).push(entry);
  }

  const revisions = new Map(
    (facts.risk_sets ?? []).map(([name, revision, effectiveAt, note]) => [name, { name, revision, effectiveAt, note }]),
  );
  const entries = [...new Set((facts.entrypoints ?? []).map(([entry]) => entry))];
  const stations = (facts.checkins ?? []).map(([event, entry, open, close]) => ({ event, entry, open, close }));
  const labelHash = new Map((facts.synthetic_passwords ?? []).map(([label, password]) => [label, hashPassword(password)]));

  const accounts = new Map();
  for (const [person, login, factor] of facts.people ?? []) {
    accounts.set(login, { person, login, factor, labels: new Set() });
  }
  for (const [label] of facts.synthetic_passwords ?? []) {
    const match = /(\d+)/.exec(label);
    const login = match && `login-${match[1]}`;
    if (login && accounts.has(login)) accounts.get(login).labels.add(label);
  }

  const observedResets = events.filter((o) => o.kind === 'reset-accepted').map((o) => ({
    id: o.id,
    account: o.claims.account,
    attempt: o.claims.attempt,
    hash: labelHash.get(o.claims.attempt),
    entrance: o.claims.entrance,
    at: o.arrived_at,
    source: 'observed',
  }));
  const visibilityEvents = events.filter((o) => o.kind === 'reset-visible');
  const factorProofs = events.filter((o) => o.kind === 'factor-proof');
  const observedConfirmations = events.filter((o) => o.kind === 'confirmed').map((o) => ({
    id: o.id,
    person: o.claims.person,
    event: o.claims.event,
    at: o.arrived_at,
    via: 'desk',
    reference: o.claims.confirmation,
  }));

  // 初始口令：账号名下未被任何换密受理引用的口令；有多个时优先取被最早清单收录的（即“老口令”）。
  const attemptLabels = new Set(observedResets.map((r) => r.attempt));
  const earliestRevisionListing = (label) => {
    let best = Infinity;
    for (const [name, other] of facts.risk_matches ?? []) {
      if (other === label) best = Math.min(best, revisions.get(name)?.revision ?? Infinity);
    }
    return best;
  };
  const initialLabelOf = (login) => {
    const account = accounts.get(login);
    if (!account) return null;
    const candidates = [...account.labels].filter((label) => !attemptLabels.has(label));
    candidates.sort((a, b) => earliestRevisionListing(a) - earliestRevisionListing(b) || a.localeCompare(b));
    return candidates[0] ?? null;
  };

  // 本地动作：换密受理、挂起的换密、会话、签到确认、值班员处理记录。
  const localResets = [];
  const pendings = [];
  const sessions = new Map();
  const localConfirmations = [];
  const dutyAcks = [];
  let sequence = 0;
  const nextId = (prefix) => `${prefix}-${++sequence}`;

  const fail = (status, reason, message, extra = {}) =>
    Object.assign(new Error(message), { status, reason, ...extra });

  const allResets = () => [...observedResets, ...localResets];

  // 换密记录在某入口的可见性：受理入口即时可见，其他入口要等该入口发出的 reset-visible。
  const visibleAt = (reset, entry, at) =>
    reset.entrance === entry
      ? at >= reset.at
      : visibilityEvents.some((o) => o.claims.request === reset.id && o.issuer === entry && o.arrived_at <= at);

  const resetsFor = (login, at) =>
    allResets().filter((r) => r.account === login && r.at <= at).sort((a, b) => a.at - b.at);
  const newestReset = (login, at) => resetsFor(login, at).at(-1) ?? null;

  // 某入口此刻认可的口令记录：该入口可见的最近一次换密，否则是初始口令。
  const credentialAt = (login, entry, at) => {
    const known = resetsFor(login, at).filter((r) => visibleAt(r, entry, at));
    const latest = known.at(-1);
    if (latest) return { hash: latest.hash, via: latest.id, kind: 'reset' };
    const initial = initialLabelOf(login);
    return initial ? { hash: labelHash.get(initial), via: 'initial', kind: 'initial' } : null;
  };

  // 生效中的清单修订：已生效且修订号最高者（新版替换旧版）。
  const revisionInEffectAt = (at) => {
    let best = null;
    for (const r of revisions.values()) {
      if (r.effectiveAt <= at && (!best || r.revision > best.revision)) best = r;
    }
    return best;
  };

  // 入口真正见过的清单修订：目录公布的初见时刻 + 该入口签收的 catalog-observed。
  const entryKnownRevisions = (entry, at) => {
    const known = new Set();
    for (const [name, number, since] of facts.entrypoints ?? []) {
      if (name !== entry || since > at) continue;
      for (const r of revisions.values()) if (r.revision === number) known.add(r.name);
    }
    for (const o of events) {
      if (o.kind === 'catalog-observed' && o.issuer === entry && o.arrived_at <= at) known.add(o.claims.revision);
    }
    return known;
  };

  // 该入口此刻应核对的清单：生效中的修订必须真正到达该入口，否则视为取不到。
  const applicableAt = (entry, at) => {
    const effective = revisionInEffectAt(at);
    if (!effective) return { status: 'none' };
    return entryKnownRevisions(entry, at).has(effective.name)
      ? { status: 'ok', revision: effective.name }
      : { status: 'unavailable', expected: effective.name };
  };

  const isListed = async (revision, hash) => {
    try {
      return await riskChecker(revision, hash);
    } catch (error) {
      throw fail(503, 'list-unavailable', '风险清单暂时取不到，无法完成口令检查', {
        expected: revision,
        cause: error.message,
      });
    }
  };

  const now = () =>
    Math.max(
      0,
      ...events.map((o) => o.arrived_at),
      ...localResets.map((r) => r.at),
      ...localConfirmations.map((c) => c.at),
    );

  const requireAt = (at) => {
    const value = at === undefined || at === null ? now() : Number(at);
    if (!Number.isInteger(value) || value < 0) throw fail(400, 'bad-time', 'at 应是非负整数秒');
    return value;
  };
  const requireAccount = (login) => {
    const account = accounts.get(login);
    if (!account) throw fail(404, 'unknown-account', `查无账号 ${login}`);
    return account;
  };
  const requireEntry = (entry) => {
    if (!entries.includes(entry)) throw fail(404, 'unknown-entry', `查无入口 ${entry}`);
  };

  // 会话分级在使用时重新判定：普通会话可因新清单生效而降级为更换口令专用。
  const sessionClass = async (session, at) => {
    const credential = credentialAt(session.account, session.entry, at);
    if (!credential || credential.hash !== session.passwordHash) return { class: 'stale' };
    const applicable = applicableAt(session.entry, at);
    if (applicable.status === 'none') return { class: 'full', revision: null };
    if (applicable.status !== 'ok') return { class: 'uncertain', expected: applicable.expected };
    return (await isListed(applicable.revision, session.passwordHash))
      ? { class: 'change-only', revision: applicable.revision }
      : { class: 'full', revision: applicable.revision };
  };

  // 登录：只依据本次证明知道的口令、该入口真正核对的清单、各站公布的生效期。
  const login = async ({ entry, account, password, at }) => {
    const t = requireAt(at);
    requireEntry(entry);
    const record = requireAccount(account);
    if (typeof password !== 'string' || !password) throw fail(400, 'bad-request', '缺少口令');
    const hash = hashPassword(password);
    const credential = credentialAt(account, entry, t);
    if (!credential || credential.hash !== hash) {
      // 旧口令与未知口令同样拒绝，不区分，避免借响应窥探口令状态；旧口令一律不能拓宽访问。
      throw fail(403, 'credential-rejected', '该入口未认可此口令');
    }
    const applicable = applicableAt(entry, t);
    if (applicable.status === 'unavailable') {
      throw fail(503, 'list-unavailable', '该入口暂时取不到应核对的清单修订', { expected: applicable.expected });
    }
    const listed = applicable.status === 'ok' ? await isListed(applicable.revision, hash) : false;
    const session = { id: nextId('sess'), account, person: record.person, entry, passwordHash: hash, createdAt: t };
    sessions.set(session.id, session);
    return {
      sessionId: session.id,
      person: record.person,
      account,
      entry,
      at: t,
      class: listed ? 'change-only' : 'full',
      revisionChecked: applicable.status === 'ok' ? applicable.revision : null,
      ...(listed ? { required: 'password-reset' } : {}),
    };
  };

  // 换密：失败重试只能接着核对原换密；受理后按各入口可见性与应适用清单给出恢复路径。
  const reset = async ({ entry, account, currentPassword, newPassword, at }) => {
    const t = requireAt(at);
    requireEntry(entry);
    requireAccount(account);
    const credential = credentialAt(account, entry, t);
    if (!credential || hashPassword(currentPassword ?? '') !== credential.hash) {
      throw fail(403, 'credential-rejected', '该入口未认可当前口令');
    }
    if (typeof newPassword !== 'string' || !newPassword) throw fail(400, 'bad-request', '缺少新口令');
    const applicable = applicableAt(entry, t);
    if (applicable.status !== 'ok') {
      throw fail(503, 'check-incomplete', '新口令检查尚未完成：该入口取不到应核对的清单修订', {
        expected: applicable.expected ?? null,
      });
    }
    const newHash = hashPassword(newPassword);
    let pending = pendings.find((p) => p.account === account && p.status === 'open');
    if (await isListed(applicable.revision, newHash)) {
      if (!pending) {
        pending = { id: nextId('pending'), account, entrance: entry, openedAt: t, attempts: [], status: 'open' };
        pendings.push(pending);
      }
      pending.attempts.push({ at: t, revision: applicable.revision, result: 'listed' });
      throw fail(422, 'new-password-listed', '新口令命中风险清单，请另选口令继续原换密', {
        pendingReset: pending.id,
        revision: applicable.revision,
      });
    }
    const record = {
      id: nextId('local-reset'),
      account,
      hash: newHash,
      entrance: entry,
      at: t,
      continues: pending?.id ?? null,
      source: 'local',
    };
    localResets.push(record);
    if (pending) pending.status = 'accepted';
    const recovery = [];
    for (const other of entries) {
      if (!visibleAt(record, other, t)) {
        recovery.push({ entry: other, usable: false, reason: 'awaiting-visibility' });
        continue;
      }
      const there = applicableAt(other, t);
      if (there.status !== 'ok') {
        recovery.push({ entry: other, usable: false, reason: 'list-unavailable', expected: there.expected ?? null });
        continue;
      }
      const listed = await isListed(there.revision, newHash);
      recovery.push({ entry: other, usable: !listed, reason: listed ? 'attempt-listed' : 'ok', revision: there.revision });
    }
    return { resetId: record.id, account, entrance: entry, at: t, continues: record.continues, revisionChecked: applicable.revision, recovery };
  };

  // 已确认的签到按（人员， 场次）唯一：签到台证据优先，本地确认不重复计入。
  const confirmations = (at = Infinity) => {
    const byPair = new Map();
    for (const c of [...observedConfirmations, ...localConfirmations]) {
      if (c.at > at) continue;
      const key = `${c.person}|${c.event}`;
      if (!byPair.has(key) || c.via === 'desk') byPair.set(key, c);
    }
    return [...byPair.values()];
  };

  // 正式提交：只接受已完成所需处理的会话，或本人名下独立认证器针对该次提交的核验。
  const submitCheckin = async ({ event, at, sessionId, authenticator }) => {
    const t = requireAt(at);
    const station = stations.find((s) => s.event === event);
    if (!station) throw fail(404, 'unknown-event', `查无签到场次 ${event}`);
    if (t < station.open || t > station.close) {
      throw fail(409, 'outside-window', `场次 ${event} 的签到窗口为 ${station.open}–${station.close}`);
    }
    let person;
    let via;
    if (sessionId) {
      const session = sessions.get(sessionId);
      if (!session) throw fail(404, 'unknown-session', '会话不存在');
      if (session.entry !== station.entry) throw fail(403, 'wrong-entry', `场次 ${event} 属于入口 ${station.entry}`);
      const current = await sessionClass(session, t);
      if (current.class === 'stale') throw fail(403, 'session-stale', '会话已失效，请重新登录');
      if (current.class === 'change-only') {
        throw fail(403, 'password-change-required', '该会话仅限更换口令，不能提交签到', { revision: current.revision });
      }
      if (current.class === 'uncertain') {
        throw fail(503, 'check-incomplete', '口令检查尚未完成，签到受阻', { expected: current.expected });
      }
      person = session.person;
      via = 'session';
    } else if (authenticator) {
      const { account, factor } = authenticator;
      const record = requireAccount(account);
      if (record.factor !== factor) throw fail(403, 'authenticator-not-registered', '认证器未登记在该人员名下');
      // 独立认证器的可用性与换密进度无关：合规认证器不因换密重试被停用。
      const proof = factorProofs.find(
        (o) => o.arrived_at <= t && o.claims.account === account && o.claims.factor === factor && o.claims.event === event,
      );
      if (!proof) throw fail(403, 'authenticator-proof-required', '需要认证器针对该次提交的核验');
      person = record.person;
      via = 'authenticator';
    } else {
      throw fail(400, 'credentials-required', '需要会话或独立认证器核验');
    }
    const existing = confirmations(t).find((c) => c.person === person && c.event === event);
    if (existing) return { confirmation: existing, duplicate: true };
    const confirmation = { id: nextId('confirm'), person, event, at: t, via };
    localConfirmations.push(confirmation);
    return { confirmation, duplicate: false };
  };

  // 低风险查看：任何真实会话（含更换口令专用）都可查看自己的签到情况。
  const checkinStatus = async ({ sessionId, at }) => {
    const t = requireAt(at);
    const session = sessions.get(sessionId);
    if (!session) throw fail(404, 'unknown-session', '会话不存在');
    const current = await sessionClass(session, t);
    if (current.class === 'stale') throw fail(403, 'session-stale', '会话已失效，请重新登录');
    return {
      person: session.person,
      account: session.account,
      entry: session.entry,
      at: t,
      sessionClass: current.class,
      stations: stations.map((s) => ({
        event: s.event,
        entry: s.entry,
        window: [s.open, s.close],
        withinWindow: t >= s.open && t <= s.close,
      })),
      confirmations: confirmations(t).filter((c) => c.person === session.person),
    };
  };

  // 队员视角：此刻可以用哪种真实身份办理哪一站的签到。
  const memberOptions = async ({ person, at }) => {
    const t = requireAt(at);
    const record = [...accounts.values()].find((a) => a.person === person);
    if (!record) throw fail(404, 'unknown-person', `查无人员 ${person}`);
    const result = [];
    for (const s of stations) {
      const credential = credentialAt(record.login, s.entry, t);
      const applicable = applicableAt(s.entry, t);
      const newest = newestReset(record.login, t);
      const passwordPath = { type: 'password', entry: s.entry, usable: false };
      if (applicable.status === 'unavailable') {
        Object.assign(passwordPath, { reason: 'list-unavailable', expected: applicable.expected });
      } else if (!credential) {
        Object.assign(passwordPath, { reason: 'no-credential' });
      } else {
        const listed = applicable.status === 'ok' ? await isListed(applicable.revision, credential.hash) : false;
        Object.assign(
          passwordPath,
          listed
            ? { reason: 'password-listed', revision: applicable.revision }
            : { usable: true, revision: applicable.status === 'ok' ? applicable.revision : null },
        );
      }
      if (newest && !visibleAt(newest, s.entry, t)) passwordPath.pathRecheck = newest.id;
      result.push({
        station: s.event,
        entry: s.entry,
        window: [s.open, s.close],
        withinWindow: t >= s.open && t <= s.close,
        identities: [passwordPath, { type: 'authenticator', factor: record.factor, usable: true }],
        confirmed: confirmations(t).filter((c) => c.person === person && c.event === s.event),
      });
    }
    return { person, account: record.login, at: t, stations: result };
  };

  // 安全班看板：按站、清单修订、问题原因分辨人员。
  // await-reset：当前口令命中清单且尚无换密受理；path-recheck：换密已受理但该入口尚未可见；
  // no-normal-entry：已受理的新口令仍不合规，或该入口取不到清单，当前不存在正常提交入口。
  const securityBoard = async ({ at, station, revision, reason }) => {
    const t = requireAt(at);
    const rows = [];
    for (const record of accounts.values()) {
      for (const s of stations) {
        if (t < s.open || t > s.close) continue;
        if (confirmations(t).some((c) => c.person === record.person && c.event === s.event)) continue;
        const applicable = applicableAt(s.entry, t);
        const newest = newestReset(record.login, t);
        const credential = credentialAt(record.login, s.entry, t);
        const seen = applicable.status === 'ok' ? applicable.revision : applicable.expected ?? null;
        let category = null;
        const detail = {};
        if (newest && !visibleAt(newest, s.entry, t)) {
          category = 'path-recheck';
          Object.assign(detail, { reset: newest.id, acceptedAt: newest.entrance });
        } else if (applicable.status !== 'ok') {
          category = 'no-normal-entry';
          Object.assign(detail, { cause: 'list-unavailable', expected: applicable.expected ?? null });
        } else if (credential && (await isListed(applicable.revision, credential.hash))) {
          if (newest && credential.via === newest.id) {
            category = 'no-normal-entry';
            Object.assign(detail, { cause: 'attempt-listed', reset: newest.id, needsPasswordChange: true });
          } else {
            category = 'await-reset';
            Object.assign(detail, { cause: 'password-listed', needsPasswordChange: true });
          }
        }
        if (category) {
          rows.push({
            person: record.person,
            account: record.login,
            station: s.event,
            entry: s.entry,
            revision: seen,
            category,
            detail,
            authenticator: record.factor,
          });
        }
      }
    }
    return rows.filter(
      (row) =>
        (!station || row.station === station) &&
        (!revision || row.revision === revision) &&
        (!reason || row.category === reason),
    );
  };

  // 值班员视图：只有账号、场次、原因代码和清单修订名；不含口令、摘要或可反查的查询值，也不触发口令查询。
  const dutyBlockages = async ({ at }) => {
    const t = requireAt(at);
    const rows = [];
    for (const record of accounts.values()) {
      for (const s of stations) {
        if (t < s.open || t > s.close) continue;
        if (confirmations(t).some((c) => c.person === record.person && c.event === s.event)) continue;
        const applicable = applicableAt(s.entry, t);
        if (applicable.status !== 'unavailable') continue;
        const newest = newestReset(record.login, t);
        const reason = newest ? 'check-incomplete' : 'list-unavailable';
        const key = `${reason}:${record.login}:${s.event}`;
        rows.push({
          blockage: key,
          account: record.login,
          person: record.person,
          station: s.event,
          entry: s.entry,
          reason,
          expectedRevision: applicable.expected,
          acknowledgements: dutyAcks.filter((a) => a.blockage === key),
        });
      }
    }
    return rows;
  };

  const ackBlockage = ({ blockage, officer, at, note }) => {
    const t = requireAt(at);
    if (!blockage || !officer) throw fail(400, 'bad-request', '需要 blockage 与 officer');
    const ack = { blockage, officer, at: t, note: note ?? null };
    dutyAcks.push(ack);
    return ack;
  };

  // 换密全景：各入口当前认可的口令记录、命中情况与可否恢复正式提交。
  const resetStatus = async ({ account, at }) => {
    const t = requireAt(at);
    requireAccount(account);
    const perEntry = [];
    for (const entry of entries) {
      const credential = credentialAt(account, entry, t);
      const applicable = applicableAt(entry, t);
      const row = {
        entry,
        credentialVia: credential?.via ?? null,
        revision: applicable.status === 'ok' ? applicable.revision : null,
        expected: applicable.expected ?? null,
      };
      if (applicable.status === 'ok' && credential) row.listed = await isListed(applicable.revision, credential.hash);
      row.canIssueFull = applicable.status === 'ok' && Boolean(credential) && !row.listed;
      perEntry.push(row);
    }
    return {
      account,
      at: t,
      resets: resetsFor(account, t).map((r) => ({ id: r.id, entrance: r.entrance, at: r.at, continues: r.continues ?? null })),
      entries: perEntry,
    };
  };

  return {
    events,
    rejected,
    now,
    login,
    reset,
    submitCheckin,
    checkinStatus,
    memberOptions,
    securityBoard,
    dutyBlockages,
    ackBlockage,
    resetStatus,
  };
}

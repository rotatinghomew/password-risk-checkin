import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createCore, createLocalRiskChecker } from '../lib/core.mjs';
import { createService } from '../service.mjs';
import { createSource } from '../source.mjs';

// 合成口令（仅演练资料）
const PW = {
  old17: 'test-only-1999',
  newA: 'test-only-race',
  newB: 'test-only-turn-492',
  other29: 'test-only-other-247',
};

let source;
let sourceUrl;
test.before(async () => {
  source = createSource().listen(0, '127.0.0.1');
  await once(source, 'listening');
  sourceUrl = `http://127.0.0.1:${source.address().port}`;
});
test.after(() => new Promise((resolve) => source.close(resolve)));

async function boot(options = { sourceUrl }) {
  const { server, core } = await createService(options);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    core,
    get: async (path) => {
      const response = await fetch(base + path);
      return { status: response.status, body: await response.json() };
    },
    post: async (path, payload) => {
      const response = await fetch(base + path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      });
      return { status: response.status, body: await response.json() };
    },
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test('登录按本次口令、该入口实际核对的清单修订分级', async () => {
  const { get, post, close } = await boot();
  try {
    // 西入口 t=36 核对 risk-r1：老口令命中 → 更换口令专用
    let r = await post('/login', { entry: 'relay-west', account: 'login-17', password: PW.old17, at: 36 });
    assert.equal(r.status, 200);
    assert.equal(r.body.class, 'change-only');
    assert.equal(r.body.revisionChecked, 'risk-r1');
    assert.equal(r.body.required, 'password-reset');

    // 未命中口令 → 正式会话
    r = await post('/login', { entry: 'relay-west', account: 'login-29', password: PW.other29, at: 36 });
    assert.equal(r.body.class, 'full');

    // 东入口 t=38 取不到生效中的 risk-r1 → 阻滞，值班员处理
    r = await post('/login', { entry: 'relay-east', account: 'login-29', password: PW.other29, at: 38 });
    assert.equal(r.status, 503);
    assert.equal(r.body.reason, 'list-unavailable');
    assert.equal(r.body.expected, 'risk-r1');

    // 东入口 t=42：change-1 尚未可见，老口令仍是该入口当前口令，命中 risk-r2 → 只能发换密专用会话
    r = await post('/login', { entry: 'relay-east', account: 'login-17', password: PW.old17, at: 42 });
    assert.equal(r.status, 200);
    assert.equal(r.body.class, 'change-only');
    assert.equal(r.body.revisionChecked, 'risk-r2');

    // 东入口 t=42：新口令记录未可见 → 不认可，不能借旧记录发正式会话
    r = await post('/login', { entry: 'relay-east', account: 'login-17', password: PW.newA, at: 42 });
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, 'credential-rejected');

    // 东入口 t=44：reset-visible 已到达，旧口令不再被认可（退出后旧口令不能拓宽访问）
    r = await post('/login', { entry: 'relay-east', account: 'login-17', password: PW.old17, at: 44 });
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, 'credential-rejected');

    // 东入口 t=44：新口令可见但命中 risk-r2 → 更换口令专用
    r = await post('/login', { entry: 'relay-east', account: 'login-17', password: PW.newA, at: 44 });
    assert.equal(r.body.class, 'change-only');
    assert.equal(r.body.revisionChecked, 'risk-r2');

    // 西入口 t=41 起新清单生效：同一口令从正式会话降级
    r = await post('/login', { entry: 'relay-west', account: 'login-17', password: PW.newA, at: 41 });
    assert.equal(r.body.class, 'change-only');
    assert.equal(r.body.revisionChecked, 'risk-r2');

    // 服务本身不提供清单内容接口
    r = await get('/risk?revision=risk-r1&prefix=ABCDE');
    assert.equal(r.status, 404);
  } finally {
    await close();
  }
});

test('会话降级后不能提交签到，低风险查看仍可用，换密后旧会话失效', async () => {
  const { get, post, close } = await boot();
  try {
    let r = await post('/login', { entry: 'relay-west', account: 'login-17', password: PW.newA, at: 39 });
    assert.equal(r.body.class, 'full');
    const session = r.body.sessionId;

    // 新清单在换密完成前生效：t=40 西入口尚未见到 risk-r2，新口令检查未完成
    r = await post('/reset', { entry: 'relay-west', account: 'login-17', currentPassword: PW.newA, newPassword: PW.newB, at: 40 });
    assert.equal(r.status, 503);
    assert.equal(r.body.reason, 'check-incomplete');
    assert.equal(r.body.expected, 'risk-r2');

    // t=41 起原会话降级为更换口令专用，不能提交签到
    r = await post('/checkin', { event: 'west-session', sessionId: session, at: 41 });
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, 'password-change-required');
    assert.equal(r.body.revision, 'risk-r2');

    // 低风险查看自己的签到情况仍可用
    r = await get(`/checkin/status?sessionId=${session}&at=41`);
    assert.equal(r.status, 200);
    assert.equal(r.body.sessionClass, 'change-only');

    // 换成合规口令后，旧会话失效
    r = await post('/reset', { entry: 'relay-west', account: 'login-17', currentPassword: PW.newA, newPassword: PW.newB, at: 41 });
    assert.equal(r.status, 200);
    r = await get(`/checkin/status?sessionId=${session}&at=42`);
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, 'session-stale');

    // 新口令登录 → 正式会话可提交；但会话不能跨入口使用
    r = await post('/login', { entry: 'relay-west', account: 'login-17', password: PW.newB, at: 42 });
    assert.equal(r.body.class, 'full');
    const fresh = r.body.sessionId;
    r = await post('/checkin', { event: 'east-session', sessionId: fresh, at: 44 });
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, 'wrong-entry');
    r = await post('/checkin', { event: 'west-session', sessionId: fresh, at: 42 });
    assert.equal(r.status, 200);
    assert.equal(r.body.duplicate, false);
  } finally {
    await close();
  }
});

test('失败重试接着核对原换密，受理后按入口可见性决定恢复路径', async () => {
  const { get, post, close } = await boot();
  try {
    // 用仍命中新清单的口令尝试 → 拒绝并挂起原换密
    let r = await post('/reset', { entry: 'relay-west', account: 'login-17', currentPassword: PW.newA, newPassword: PW.old17, at: 41 });
    assert.equal(r.status, 422);
    assert.equal(r.body.reason, 'new-password-listed');
    assert.equal(r.body.revision, 'risk-r2');
    const pending = r.body.pendingReset;

    // 重试只能接着核对原换密
    r = await post('/reset', { entry: 'relay-west', account: 'login-17', currentPassword: PW.newA, newPassword: PW.newB, at: 41 });
    assert.equal(r.status, 200);
    assert.equal(r.body.continues, pending);
    assert.equal(r.body.revisionChecked, 'risk-r2');
    const west = r.body.recovery.find((x) => x.entry === 'relay-west');
    const east = r.body.recovery.find((x) => x.entry === 'relay-east');
    assert.deepEqual([west.usable, west.reason], [true, 'ok']);
    assert.deepEqual([east.usable, east.reason], [false, 'awaiting-visibility']);

    // 另一入口暂时找不到新记录：既不认可新口令，也不得接受旧口令发正式会话
    r = await post('/login', { entry: 'relay-east', account: 'login-17', password: PW.newB, at: 50 });
    assert.equal(r.status, 403);
    r = await post('/login', { entry: 'relay-east', account: 'login-17', password: PW.old17, at: 50 });
    assert.equal(r.status, 403);

    // 换密全景：西入口可恢复正式提交，东入口当前口令仍命中清单
    r = await get('/reset/status?account=login-17&at=50');
    const w = r.body.entries.find((x) => x.entry === 'relay-west');
    const e = r.body.entries.find((x) => x.entry === 'relay-east');
    assert.equal(w.canIssueFull, true);
    assert.equal(e.canIssueFull, false);
    assert.equal(e.listed, true);
  } finally {
    await close();
  }
});

test('独立认证器针对该次提交核验，不因换密重试停用；已确认签到不取消不重复计入', async () => {
  const { get, post, close } = await boot();
  try {
    // 先制造一次失败的换密重试
    let r = await post('/reset', { entry: 'relay-west', account: 'login-17', currentPassword: PW.newA, newPassword: PW.old17, at: 41 });
    assert.equal(r.status, 422);

    // 合规认证器不受影响：t=45 已有针对 east-session 的核验
    r = await post('/checkin', { event: 'east-session', authenticator: { account: 'login-17', factor: 'key-17' }, at: 46 });
    assert.equal(r.status, 200);
    assert.equal(r.body.duplicate, false);

    // 核验是针对该次提交的：同一认证器对其他场次无效
    r = await post('/checkin', { event: 'west-session', authenticator: { account: 'login-17', factor: 'key-17' }, at: 46 });
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, 'authenticator-proof-required');

    // 未登记在本人名下的认证器无效
    r = await post('/checkin', { event: 'east-session', authenticator: { account: 'login-17', factor: 'key-29' }, at: 46 });
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, 'authenticator-not-registered');

    // 窗口外不受理
    r = await post('/checkin', { event: 'east-session', authenticator: { account: 'login-17', factor: 'key-17' }, at: 20 });
    assert.equal(r.status, 409);
    assert.equal(r.body.reason, 'outside-window');

    // 随后完成换密，已确认的签到不取消
    r = await post('/reset', { entry: 'relay-west', account: 'login-17', currentPassword: PW.newA, newPassword: PW.newB, at: 50 });
    assert.equal(r.status, 200);
    r = await get('/member/options?person=skater-17&at=60');
    const east = r.body.stations.find((s) => s.station === 'east-session');
    assert.equal(east.confirmed.length, 1);

    // 再次提交不重复计入；签到台确认（ack-1）优先
    r = await post('/checkin', { event: 'east-session', authenticator: { account: 'login-17', factor: 'key-17' }, at: 60 });
    assert.equal(r.status, 200);
    assert.equal(r.body.duplicate, true);
    assert.equal(r.body.confirmation.id, 'ack-1');
  } finally {
    await close();
  }
});

test('队员确认此刻可用哪种真实身份办理哪一站的签到', async () => {
  const { get, close } = await boot();
  try {
    // t=50：skater-17 两站口令路径都不可用（新口令命中 risk-r2），认证器可用，east-session 已确认
    let r = await get('/member/options?person=skater-17&at=50');
    const west = r.body.stations.find((s) => s.station === 'west-session');
    const east = r.body.stations.find((s) => s.station === 'east-session');
    assert.equal(east.confirmed.length, 1);
    assert.equal(east.confirmed[0].id, 'ack-1');
    const westPassword = west.identities.find((i) => i.type === 'password');
    assert.equal(westPassword.usable, false);
    assert.equal(westPassword.reason, 'password-listed');
    assert.equal(westPassword.revision, 'risk-r2');
    assert.equal(west.identities.find((i) => i.type === 'authenticator').usable, true);

    // t=42：东入口尚未见到 change-1 → 提示路径补核
    r = await get('/member/options?person=skater-17&at=42');
    const east42 = r.body.stations.find((s) => s.station === 'east-session');
    assert.equal(east42.identities.find((i) => i.type === 'password').pathRecheck, 'change-1');

    // skater-29 两站口令均可用
    r = await get('/member/options?person=skater-29&at=50');
    assert.ok(r.body.stations.every((s) => s.identities.find((i) => i.type === 'password').usable));

    // t=36：东入口清单不可得
    r = await get('/member/options?person=skater-29&at=36');
    const east36 = r.body.stations.find((s) => s.station === 'east-session');
    assert.equal(east36.identities.find((i) => i.type === 'password').reason, 'list-unavailable');
  } finally {
    await close();
  }
});

test('安全班按站、清单修订和问题原因分辨人员', async () => {
  const { get, close } = await boot();
  try {
    let r = await get('/security/board?at=42');
    // login-17 @ east-session：change-1 未在东入口可见 → 路径补核
    const recheck = r.body.find((x) => x.account === 'login-17' && x.station === 'east-session');
    assert.equal(recheck.category, 'path-recheck');
    assert.equal(recheck.detail.reset, 'change-1');
    assert.equal(recheck.revision, 'risk-r2');
    // login-17 @ west-session：已受理的新口令命中新清单 → 不存在正常提交入口
    const blocked = r.body.find((x) => x.account === 'login-17' && x.station === 'west-session');
    assert.equal(blocked.category, 'no-normal-entry');
    assert.equal(blocked.detail.cause, 'attempt-listed');
    assert.equal(blocked.detail.needsPasswordChange, true);
    // login-29 口令合规，不在板上
    assert.ok(!r.body.some((x) => x.account === 'login-29'));

    // 过滤：按原因、按站、按清单修订
    r = await get('/security/board?at=42&reason=path-recheck');
    assert.ok(r.body.length >= 1 && r.body.every((x) => x.category === 'path-recheck'));
    r = await get('/security/board?at=42&station=west-session');
    assert.ok(r.body.every((x) => x.station === 'west-session'));
    r = await get('/security/board?at=42&revision=risk-r2');
    assert.ok(r.body.every((x) => x.revision === 'risk-r2'));

    // t=36：login-17 老口令命中 risk-r1 且尚无换密 → 换密等待
    r = await get('/security/board?at=36');
    const waiting = r.body.find((x) => x.account === 'login-17' && x.station === 'west-session');
    assert.equal(waiting.category, 'await-reset');
    assert.equal(waiting.revision, 'risk-r1');
    assert.equal(waiting.detail.needsPasswordChange, true);
  } finally {
    await close();
  }
});

test('值班员处理签到阻滞，但看不到口令、摘要或可反查的查询值', async () => {
  const { get, post, close } = await boot();
  try {
    // t=40：risk-r2 已生效而西入口尚未见到 → 换密检查未完成 / 清单取不到
    let r = await get('/duty/blockages?at=40');
    const incomplete = r.body.find((x) => x.account === 'login-17');
    assert.equal(incomplete.reason, 'check-incomplete');
    assert.equal(incomplete.expectedRevision, 'risk-r2');
    assert.equal(incomplete.station, 'west-session');
    const unavailable = r.body.find((x) => x.account === 'login-29');
    assert.equal(unavailable.reason, 'list-unavailable');

    // 响应不得包含口令、口令摘要或隐私查询前缀
    const text = JSON.stringify(r.body);
    assert.ok(!text.includes('test-only'));
    assert.ok(!/"(password|hash|prefix|suffix)/i.test(text));
    for (const password of Object.values(PW)) {
      const hash = createHash('sha256').update(password).digest('hex').toUpperCase();
      assert.ok(!text.includes(hash), '不得包含口令摘要');
      assert.ok(!text.toLowerCase().includes(hash.toLowerCase()), '不得包含口令摘要');
      assert.ok(!text.includes(hash.slice(0, 5)), '不得包含可反查的查询前缀');
    }

    // 值班员登记处理
    r = await post('/duty/ack', { blockage: incomplete.blockage, officer: 'duty-01', at: 40, note: '已到场引导' });
    assert.equal(r.status, 200);
    r = await get('/duty/blockages?at=40');
    assert.equal(r.body.find((x) => x.account === 'login-17').acknowledgements.length, 1);

    // t=44 两入口都能完成核对 → 无阻滞
    r = await get('/duty/blockages?at=44');
    assert.deepEqual(r.body, []);
  } finally {
    await close();
  }
});

test('受影响口令可在登录入口直接安全更换，旧口令立即失效', async () => {
  const { post, close } = await boot();
  try {
    let r = await post('/reset', { entry: 'relay-west', account: 'login-17', currentPassword: PW.old17, newPassword: PW.newB, at: 36 });
    assert.equal(r.status, 200);
    assert.equal(r.body.revisionChecked, 'risk-r1');
    r = await post('/login', { entry: 'relay-west', account: 'login-17', password: PW.newB, at: 37 });
    assert.equal(r.body.class, 'full');
    r = await post('/login', { entry: 'relay-west', account: 'login-17', password: PW.old17, at: 37 });
    assert.equal(r.status, 403);
  } finally {
    await close();
  }
});

test('被篡改的来源消息被隔离，不进入判定', async () => {
  const { facts, observations } = JSON.parse(readFileSync(new URL('../data/sources.json', import.meta.url)));
  const keys = JSON.parse(readFileSync(new URL('../data/keys.json', import.meta.url)));
  const tampered = structuredClone(observations);
  // 改动换密事实但不改签名
  tampered[2] = { ...tampered[2], claims: { ...tampered[2].claims, attempt: 'new-17-b' } };
  const core = createCore({ facts, observations: tampered, keys, riskChecker: createLocalRiskChecker(facts) });
  assert.equal(core.rejected.length, 1);
  assert.equal(core.events.length, observations.length - 1);
  // 被篡改的 reset-accepted 不生效：东入口 t=44 仍只认可初始口令
  const session = await core.login({ entry: 'relay-east', account: 'login-17', password: PW.old17, at: 44 });
  assert.equal(session.class, 'change-only');
  await assert.rejects(
    core.login({ entry: 'relay-east', account: 'login-17', password: PW.newA, at: 44 }),
    (error) => error.reason === 'credential-rejected',
  );
});

test('来源不可达时可用本地资料与本地隐私查询办理', async () => {
  const { facts, observations } = JSON.parse(readFileSync(new URL('../data/sources.json', import.meta.url)));
  const keys = JSON.parse(readFileSync(new URL('../data/keys.json', import.meta.url)));
  const { get, post, close } = await boot({ data: { facts, observations, keys } });
  try {
    let r = await get('/healthz');
    assert.equal(r.body.status, 'ready');
    assert.equal(r.body.events, observations.length);
    r = await post('/login', { entry: 'relay-west', account: 'login-29', password: PW.other29, at: 36 });
    assert.equal(r.body.class, 'full');
    r = await post('/login', { entry: 'relay-west', account: 'login-17', password: PW.old17, at: 36 });
    assert.equal(r.body.class, 'change-only');
  } finally {
    await close();
  }
});
